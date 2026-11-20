"""
proxy_pool.py — Direct-First TLS-verified HTTP CONNECT proxy chain & Settings worker
for OpenCode v1.18.35 LLM gateway traffic (PGRS E5 Resilience & Egress).

Adapted from paraKang's concurrent HTTP CONNECT proxy validation (`common_func.py` /
`tasks.py`) and hardened for long-lived OpenCode SSE tool-call sessions:
  1. Three Modes (persisted in `mcp/data/proxy_settings.json`):
     - `direct_first` (default): normal runs use Direct host egress (zero proxy latency);
       verified proxy chain engages automatically when Direct hits HTTP 429 quota limits.
     - `proxy_chain`: routes OpenCode LLM traffic through the verified usable proxy chain
       from attempt 0, rotating across verified exits on 429 or transport stalls.
     - `off`: disables proxy failover completely (Direct host only).
  2. Three-Stage Active Proxy Worker (triggered explicitly via Settings Refresh):
     - Stage A: TCP connect + `CONNECT opencode.ai:443 HTTP/1.1` -> `200`.
     - Stage B: Strict X.509 certificate & hostname verification via
       `ssl.create_default_context()` (`server_hostname="opencode.ai"`) — blocks MITM.
     - Stage C: Multi-MTU TLS request (`GET /zen/v1/models`) verifying `HTTP/1.1 200` +
       live OpenCode JSON model catalog (eliminates Cloudflare-403/429 & captive portals).
  3. Dual-Stack Native Loopback Priority: detects `conf/egress-forwarder.py`
     (`127.0.0.1:18884` Direct-IPv4, `127.0.0.1:18886` Direct-IPv6) so alternate native
     address families are preferred ahead of third-party public proxies.
  4. Strict Boundary Isolation: proxy env vars apply ONLY to `opencode` LLM egress via
     `batitong.sh` (`NO_PROXY` excludes loopback, MCP, Ollama, and Docker bridge) and
     NEVER enter the `batitong` offensive Kali toolbox container.
"""
from __future__ import annotations

import json
import os
import re
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_SAFE_PROXY_RE = re.compile(
    r"^(?:https?|socks5h?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}$"
)
_HOSTPORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$")

# Public HTTPS proxy feeds adapted from paraKang/web/paraKang/tasks.py
_PUBLIC_SOURCES: Tuple[str, ...] = (
    "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.json",
    "https://api.proxyscrape.com/v3/free-proxy-list/get?request=displayproxies&protocol=http&proxy_format=ipport&format=text&timeout=4000",
)

_LOOPBACK_FORWARDERS: Tuple[Tuple[str, str], ...] = (
    ("http://127.0.0.1:18884", "direct-ipv4"),
    ("http://127.0.0.1:18886", "direct-ipv6"),
)

_TARGET_HOST = "opencode.ai"
_TARGET_PORT = 443
_QUOTA_COOLDOWN_SECONDS = 3600.0
_STALL_COOLDOWN_SECONDS = 1800.0
_MAX_CANDIDATES_TO_PROBE = 180
_MAX_VERIFIED_POOL = 16
_VALID_MODES = ("direct_first", "proxy_chain", "off")

# --- Adaptive re-verification (dead/decayed proxy mitigation) ---------------
# Free public proxy lists churn fast (an IP verified usable now can die within
# minutes). Rather than trust a once-verified pool indefinitely, a background
# watchdog (`_proxy_pool_maintainer` below) periodically re-checks staleness:
_AUTO_REFRESH_TTL_SECONDS = 600.0      # proactively re-verify every 10 min
_MIN_HEALTHY_FLOOR = 2                 # if fewer than this many proxies are
                                        # still healthy, refresh early
_REFRESH_MIN_GAP_SECONDS = 60.0        # debounce: never force-refresh more
                                        # than once per minute

_NO_PROXY_DEFAULT = (
    "127.0.0.1,localhost,::1,batitong,batitong-ollama,batitong-web-api,"
    "host.docker.internal,.local,.internal"
)

# >4 KB padding proves multi-MTU TLS write stability while querying the lightweight,
# zero-token `/zen/v1/models` endpoint to confirm Cloudflare/Zen API usability.
_MTU_PAD = "x" * 4096
_VERIFY_MODELS_REQ = (
    f"GET /zen/v1/models HTTP/1.1\r\n"
    f"Host: {_TARGET_HOST}\r\n"
    f"User-Agent: opencode/1.18.35\r\n"
    f"Accept: application/json\r\n"
    f"X-Tunnel-MTU-Check: {_MTU_PAD}\r\n"
    f"Connection: close\r\n\r\n"
).encode("ascii")

_API_DIR = Path(__file__).resolve().parent
_SETTINGS_FILE = _API_DIR.parent / "data" / "proxy_settings.json"
# Reactive trigger: `conf/zen-gateway-forwarder.js` (the actual component that
# observes REAL per-request egress failures — see its own cooldown ladder)
# touches this sentinel file the moment an entire request's egress ladder
# (direct + every verified proxy) is exhausted, so a pool that just went
# stale gets re-verified almost immediately instead of waiting out the full
# TTL. Both sides share this file via the SAME bind-mounted `mcp/data`
# directory used for `proxy_settings.json` itself.
_REFRESH_SENTINEL = _SETTINGS_FILE.parent / ".proxy_refresh_requested"


def _utc_iso(ts: Optional[float] = None) -> str:
    dt = datetime.fromtimestamp(time.time() if ts is None else ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_proxy_tokens(raw_text: str) -> List[str]:
    out: List[str] = []
    for tok in re.split(r"[\r\n,;]+", raw_text or ""):
        s = tok.strip()
        if not s or s.startswith("#"):
            continue
        if _HOSTPORT_RE.match(s):
            s = f"http://{s}"
        if _SAFE_PROXY_RE.match(s) and s not in out:
            out.append(s)
    return out


def _mask_proxy_url(url: str) -> str:
    """Redact embedded proxy credentials in UI/API snapshots."""
    if "@" not in url or "://" not in url:
        return url
    scheme, rest = url.split("://", 1)
    _creds, hostpart = rest.rsplit("@", 1)
    return f"{scheme}://***@{hostpart}"


class SmartProxyPool:
    """Thread-safe Direct-First + TLS-verified HTTP CONNECT proxy chain & worker."""

    def __init__(self, settings_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._settings_path = settings_path or _SETTINGS_FILE
        self._mode: str = self._default_env_mode()
        self._auto_public_sources: bool = self._default_env_auto_pool()
        self._custom_proxies_raw: str = ""
        self._verified: List[Dict[str, Any]] = []
        self._cooldown_until: Dict[str, float] = {}
        self._fail_counts: Dict[str, int] = {}
        self._last_refresh: float = 0.0
        self._last_candidate_count: int = 0
        self._checked_progress: int = 0
        self._refreshing: bool = False
        self._last_error: str = ""
        self._rr_idx: int = 0
        self._load_persisted()

    @staticmethod
    def _default_env_mode() -> str:
        raw = os.getenv("BATITONG_PROXY_MODE", "direct_first").strip().lower()
        return raw if raw in _VALID_MODES else "direct_first"

    @staticmethod
    def _default_env_auto_pool() -> bool:
        val = os.getenv("BATITONG_AUTO_PROXY_POOL", "true").strip().lower()
        return val not in ("0", "false", "no", "off")

    @staticmethod
    def env_explicit_proxies() -> List[str]:
        raw_pool = os.getenv("BATITONG_PROXY_POOL", "").strip()
        raw_single = os.getenv("BATITONG_PROXY_URL", "").strip()
        combined = "\n".join(x for x in (raw_single, raw_pool) if x)
        return _normalize_proxy_tokens(combined)

    def _load_persisted(self) -> None:
        if not self._settings_path.is_file():
            return
        try:
            data = json.loads(self._settings_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            mode = str(data.get("mode") or "").strip().lower()
            if mode in _VALID_MODES:
                self._mode = mode
            if isinstance(data.get("auto_public_sources"), bool):
                self._auto_public_sources = data["auto_public_sources"]
            if isinstance(data.get("custom_proxies"), str):
                self._custom_proxies_raw = data["custom_proxies"][:32000]
            verified = data.get("verified_proxies")
            if isinstance(verified, list):
                clean: List[Dict[str, Any]] = []
                for item in verified[:_MAX_VERIFIED_POOL]:
                    if not isinstance(item, dict):
                        continue
                    u = str(item.get("url") or "").strip()
                    if _SAFE_PROXY_RE.match(u):
                        clean.append({
                            "url": u,
                            "rtt_ms": int(item.get("rtt_ms", 0) or 0),
                            "source": str(item.get("source") or "persisted"),
                            "verified_at": float(item.get("verified_at") or 0.0),
                        })
                self._verified = clean
            self._last_refresh = float(data.get("last_refresh") or 0.0)
            self._last_candidate_count = int(data.get("last_candidate_count") or 0)
        except Exception:
            pass

    def _save_persisted_unlocked(self) -> None:
        payload = {
            "mode": self._mode,
            "auto_public_sources": self._auto_public_sources,
            "custom_proxies": self._custom_proxies_raw,
            "verified_proxies": self._verified,
            "last_refresh": self._last_refresh,
            "last_checked_at": _utc_iso(self._last_refresh) if self._last_refresh > 0 else None,
            "last_candidate_count": self._last_candidate_count,
        }
        try:
            self._settings_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._settings_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            tmp.replace(self._settings_path)
        except OSError:
            pass

    def update_config(
        self,
        mode: Optional[str] = None,
        auto_public_sources: Optional[bool] = None,
        custom_proxies: Optional[str] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if mode is not None:
                m = mode.strip().lower()
                if m not in _VALID_MODES:
                    raise ValueError(f"mode must be one of {_VALID_MODES}")
                self._mode = m
            if auto_public_sources is not None:
                self._auto_public_sources = bool(auto_public_sources)
            if custom_proxies is not None:
                self._custom_proxies_raw = str(custom_proxies)[:32000]
            self._save_persisted_unlocked()
        return self.snapshot()

    def configured_explicit_proxies(self) -> List[str]:
        with self._lock:
            custom_raw = self._custom_proxies_raw
        merged: List[str] = []
        for u in [*self.env_explicit_proxies(), *_normalize_proxy_tokens(custom_raw)]:
            if u not in merged:
                merged.append(u)
        return merged

    def _is_healthy(self, key: str, now: Optional[float] = None) -> bool:
        t = time.time() if now is None else now
        return self._cooldown_until.get(key, 0.0) <= t

    def mark_quota_limited(
        self, proxy_url: Optional[str], cooldown_sec: float = _QUOTA_COOLDOWN_SECONDS
    ) -> None:
        key = proxy_url if proxy_url else "DIRECT"
        with self._lock:
            self._cooldown_until[key] = max(
                self._cooldown_until.get(key, 0.0),
                time.time() + max(60.0, cooldown_sec),
            )

    def mark_transport_failure(self, proxy_url: Optional[str]) -> None:
        if not proxy_url:
            return
        with self._lock:
            cnt = self._fail_counts.get(proxy_url, 0) + 1
            self._fail_counts[proxy_url] = cnt
            self._cooldown_until[proxy_url] = (
                time.time() + _STALL_COOLDOWN_SECONDS * min(cnt, 4)
            )

    def mark_success(self, proxy_url: Optional[str]) -> None:
        key = proxy_url if proxy_url else "DIRECT"
        with self._lock:
            self._cooldown_until.pop(key, None)
            self._fail_counts.pop(key, None)

    @staticmethod
    def _fetch_public_candidates() -> List[str]:
        seen: set[str] = set()
        candidates: List[str] = []
        for url in _PUBLIC_SOURCES:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    raw = resp.read(4 * 1024 * 1024).decode("utf-8", errors="replace")
                if raw.lstrip().startswith("["):
                    for entry in json.loads(raw):
                        hp = f"{entry.get('ip', '')}:{entry.get('port', '')}".strip()
                        if _HOSTPORT_RE.match(hp) and hp not in seen:
                            seen.add(hp)
                            candidates.append(f"http://{hp}")
                else:
                    for line in raw.splitlines():
                        hp = line.strip()
                        if _HOSTPORT_RE.match(hp) and hp not in seen:
                            seen.add(hp)
                            candidates.append(f"http://{hp}")
            except Exception:
                continue
        return candidates[:_MAX_CANDIDATES_TO_PROBE]

    @staticmethod
    def _verify_single_http_connect(proxy_url: str, source: str) -> Optional[Dict[str, Any]]:
        """Three-stage check: HTTP CONNECT + X.509 cert match + HTTP 200 /zen/v1/models JSON."""
        if not proxy_url.startswith("http://"):
            return {
                "url": proxy_url,
                "rtt_ms": 0,
                "source": source,
                "verified_at": time.time(),
            }
        hp = proxy_url[len("http://"):].split("/", 1)[0]
        if "@" in hp or ":" not in hp:
            # Authenticated operator HTTP proxy: preserve credentials without unauth probe.
            return {
                "url": proxy_url,
                "rtt_ms": 0,
                "source": source,
                "verified_at": time.time(),
            }
        host, port_s = hp.rsplit(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return None

        ctx = ssl.create_default_context()
        t0 = time.monotonic()
        sock: Optional[socket.socket] = None
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            sock = socket.create_connection((host, port), timeout=3.5)
            sock.settimeout(4.5)
            connect_req = (
                f"CONNECT {_TARGET_HOST}:{_TARGET_PORT} HTTP/1.1\r\n"
                f"Host: {_TARGET_HOST}:{_TARGET_PORT}\r\n"
                f"Proxy-Connection: keep-alive\r\n\r\n"
            ).encode("ascii")
            sock.sendall(connect_req)
            banner = b""
            while b"\r\n\r\n" not in banner and len(banner) < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    return None
                banner += chunk
            status_line = banner.split(b"\r\n", 1)[0]
            if b" 200" not in status_line:
                return None

            # Stage B: Strict X.509 certificate & hostname validation (blocks MITM proxies)
            tls_sock = ctx.wrap_socket(sock, server_hostname=_TARGET_HOST)
            tls_sock.settimeout(6.0)

            # Stage C: Real multi-MTU API readiness check against /zen/v1/models
            tls_sock.sendall(_VERIFY_MODELS_REQ)
            resp = b""
            while len(resp) < 12288:
                part = tls_sock.recv(4096)
                if not part:
                    break
                resp += part
                if b'"big-pickle"' in resp or b'"object":"list"' in resp.replace(b" ", b""):
                    break

            head_line = resp.split(b"\r\n", 1)[0]
            compact = resp.replace(b" ", b"")
            if not head_line.startswith(b"HTTP/1.1 200") and not head_line.startswith(b"HTTP/1.0 200"):
                return None
            if b'"object":"list"' not in compact and b'"big-pickle"' not in resp:
                return None

            rtt_ms = int(round((time.monotonic() - t0) * 1000))
            return {
                "url": proxy_url,
                "rtt_ms": rtt_ms,
                "source": source,
                "verified_at": time.time(),
            }
        except Exception:
            return None
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except Exception:
                    pass
            elif sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def refresh(self, force: bool = True) -> List[Dict[str, Any]]:
        """Run the active proxy verification worker and persist usable proxies."""
        with self._lock:
            if self._refreshing:
                return list(self._verified)
            if not force and self._verified:
                return list(self._verified)
            self._refreshing = True
            self._checked_progress = 0
            self._last_error = ""
            auto_pub = self._auto_public_sources

        try:
            explicit = self.configured_explicit_proxies()
            tasks: List[Tuple[str, str]] = []
            seen: set[str] = set()

            # 1) Local dual-stack loopback forwarders (when running on same network ns)
            for lb_url, lb_src in _LOOPBACK_FORWARDERS:
                if lb_url not in seen:
                    seen.add(lb_url)
                    tasks.append((lb_url, lb_src))

            # 2) Operator explicit/custom proxies
            for u in explicit:
                if u not in seen:
                    seen.add(u)
                    tasks.append((u, "custom"))

            # 3) Public feeds (paraKang sources) when enabled
            if auto_pub:
                for u in self._fetch_public_candidates():
                    if u not in seen:
                        seen.add(u)
                        tasks.append((u, "public-pool"))

            with self._lock:
                self._last_candidate_count = len(tasks)

            verified: List[Dict[str, Any]] = []
            if tasks:
                with ThreadPoolExecutor(max_workers=min(36, len(tasks))) as pool:
                    futs = [
                        pool.submit(self._verify_single_http_connect, u, src)
                        for u, src in tasks
                    ]
                    for fut in as_completed(futs):
                        res = fut.result()
                        with self._lock:
                            self._checked_progress += 1
                        if res is not None:
                            verified.append(res)

            def _rank(item: Dict[str, Any]) -> Tuple[int, int]:
                src = item.get("source", "")
                tier = 0 if src == "custom" else (1 if src.startswith("direct-") else 2)
                return (tier, int(item.get("rtt_ms", 9999)))

            verified.sort(key=_rank)
            verified = verified[:_MAX_VERIFIED_POOL]

            with self._lock:
                self._verified = verified
                self._last_refresh = time.time()
                self._rr_idx = 0
                self._save_persisted_unlocked()
                return list(self._verified)
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)[:240]
                return list(self._verified)
        finally:
            with self._lock:
                self._refreshing = False

    def trigger_refresh_async(self) -> Dict[str, Any]:
        """Start background proxy verification worker (Settings Refresh trigger)."""
        with self._lock:
            already = self._refreshing
        if not already:
            threading.Thread(target=self.refresh, kwargs={"force": True}, daemon=True).start()
            # Brief yield so `refreshing: true` is immediately observable in the response
            time.sleep(0.05)
        return self.snapshot()

    @staticmethod
    def consume_refresh_sentinel() -> bool:
        """Check-and-clear the reactive refresh-request marker that the Zen Gateway
        Forwarder touches when a request exhausts its entire egress ladder. Returns
        True exactly once per touch (the file is removed as part of consuming it)."""
        try:
            _REFRESH_SENTINEL.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False

    def maybe_auto_refresh(self) -> bool:
        """Adaptive re-verification: called periodically by the background watchdog
        (`_proxy_pool_maintainer` in http_server.py). Returns True if a refresh was
        (asynchronously) kicked off. A proxy pool verified once can decay within
        minutes (free public lists churn fast), so staleness is corrected via three
        independent triggers, debounced to at most one forced refresh per
        `_REFRESH_MIN_GAP_SECONDS`:
          1. Reactive: the forwarder signalled a fully-exhausted egress ladder.
          2. Proactive/floor: fewer than `_MIN_HEALTHY_FLOOR` proxies remain healthy
             while the operator has proxy_chain/direct_first configured with sources.
          3. Proactive/TTL: the last verification is older than `_AUTO_REFRESH_TTL_SECONDS`.
        No-ops entirely when mode is "off" or no proxy sources are configured at all
        (nothing to keep warm).
        """
        sentinel_hit = self.consume_refresh_sentinel()
        with self._lock:
            mode = self._mode
            has_sources = bool(self._auto_public_sources) or bool(self.configured_explicit_proxies())
            now = time.time()
            since_last = now - self._last_refresh if self._last_refresh > 0 else float("inf")
            healthy = sum(1 for e in self._verified if self._is_healthy(e["url"], now))
            already_refreshing = self._refreshing
            debounced = since_last < _REFRESH_MIN_GAP_SECONDS

        if mode == "off" or not has_sources or already_refreshing:
            return False
        if debounced and not sentinel_hit:
            # Still allow a sentinel-triggered refresh through even inside the
            # debounce window the FIRST time it fires after a refresh, but never
            # thrash on repeated sentinel touches within the same short window.
            return False

        due = sentinel_hit or healthy < _MIN_HEALTHY_FLOOR or since_last > _AUTO_REFRESH_TTL_SECONDS
        if not due:
            return False

        threading.Thread(target=self.refresh, kwargs={"force": True}, daemon=True).start()
        return True

    def env_for_proxy(self, proxy_url: Optional[str]) -> Dict[str, str]:
        """Build subprocess environment variables for a selected proxy exit."""
        if not proxy_url:
            return {}
        return {
            "HTTP_PROXY": proxy_url,
            "HTTPS_PROXY": proxy_url,
            "NO_PROXY": os.getenv("NO_PROXY", _NO_PROXY_DEFAULT),
        }

    def available_exit_count(self) -> int:
        now = time.time()
        with self._lock:
            if self._mode == "off":
                return 1
            healthy_proxies = sum(
                1 for item in self._verified if self._is_healthy(item["url"], now)
            )
        return 1 + healthy_proxies

    def select_exit(
        self, rotate: bool = False, previous: Optional[str] = None
    ) -> Optional[str]:
        """Select outbound proxy URL (`None` = Direct connection) strictly from the
        worker-verified usable list (populated when Refresh is triggered in Settings)."""
        now = time.time()
        with self._lock:
            mode = self._mode
            entries = list(self._verified)

        if mode == "off" or not entries:
            return None

        if mode == "direct_first" and not rotate and self._is_healthy("DIRECT", now):
            return None

        with self._lock:
            healthy = [e["url"] for e in entries if self._is_healthy(e["url"], now)]
            if previous:
                distinct = [u for u in healthy if u != previous]
                if distinct:
                    healthy = distinct
            if healthy:
                if rotate and previous is not None:
                    self._rr_idx = (self._rr_idx + 1) % len(healthy)
                    return healthy[self._rr_idx]
                self._rr_idx = 0
                return healthy[0]
            return None

    def snapshot(self) -> Dict[str, Any]:
        """Structured state for `GET /api/v1/settings/proxies`."""
        now = time.time()
        with self._lock:
            entries = [
                {
                    "id": idx,
                    "url": _mask_proxy_url(e["url"]),
                    "rtt_ms": e["rtt_ms"],
                    "source": e["source"],
                    "healthy": self._is_healthy(e["url"], now),
                    "cooldown_remaining_s": max(
                        0, int(round(self._cooldown_until.get(e["url"], 0.0) - now))
                    ),
                    "failures": self._fail_counts.get(e["url"], 0),
                    "verified_at": _utc_iso(e["verified_at"]) if e.get("verified_at") else None,
                }
                for idx, e in enumerate(self._verified)
            ]
            direct_cd = max(0, int(round(self._cooldown_until.get("DIRECT", 0.0) - now)))
            last_ref = self._last_refresh
            refreshing = self._refreshing
            checked = self._checked_progress
            total_cand = self._last_candidate_count
            mode = self._mode
            auto_pub = self._auto_public_sources
            custom_raw = self._custom_proxies_raw
            last_err = self._last_error

        return {
            "mode": mode,
            "strategy": "direct-first-tls-verified-connect",
            "auto_public_sources": auto_pub,
            "custom_proxies": custom_raw,
            "custom_count": len(_normalize_proxy_tokens(custom_raw)),
            "direct_healthy": direct_cd == 0,
            "direct_cooldown_remaining_s": direct_cd,
            "refreshing": refreshing,
            "checked_progress": checked,
            "total_candidates": total_cand,
            "verified_count": len(entries),
            "healthy_proxy_count": sum(1 for e in entries if e["healthy"]),
            "last_checked_at": _utc_iso(last_ref) if last_ref > 0 else None,
            "last_refresh_age_s": int(round(now - last_ref)) if last_ref > 0 else None,
            "last_error": last_err,
            "proxies": entries,
        }


PROXY_MANAGER = SmartProxyPool()
