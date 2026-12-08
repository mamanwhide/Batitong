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

import base64
import json
import os
import re
import shutil
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

# Plane A (LLM/Zen) only supports HTTP CONNECT proxies: Bun 1.3.14 (the runtime
# embedded in OpenCode 1.18.35) does not speak SOCKS in `fetch`. Keep the
# allow-list strict so unsupported schemes can never enter the verified pool and
# fail later at request time.
_SAFE_PROXY_RE = re.compile(
    r"^http://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,300}$"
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
_DIRECT_IP_CACHE: Dict[str, Any] = {"ip": None, "at": 0.0}
_DIRECT_IP_TTL_SECONDS = 600.0
_QUOTA_COOLDOWN_SECONDS = 3600.0
_STALL_COOLDOWN_SECONDS = 1800.0
_MAX_CANDIDATES_TO_PROBE = 180
_MAX_VERIFIED_POOL = 16
_VALID_MODES = ("direct_first", "proxy_chain", "off")

# A3: additive schema v2. All v1 top-level fields remain canonical; `policy`
# adds explicit controls without removing any existing capability.
_SCHEMA_VERSION = 2
_SCHEMA_ID = "batitong-proxy/2"
_DEFAULT_STICKY_TTL_MS = 30 * 60 * 1000
_MIN_STICKY_TTL_MS = 60 * 1000
_MAX_STICKY_TTL_MS = 24 * 60 * 60 * 1000
# Plane A only supports HTTP CONNECT (Bun 1.3.14 has no SOCKS in fetch).
_ALLOWED_SCHEMES = ("http",)
# Descriptive provider isolation. `opencode/*` is wired to the local broker;
# every other provider must stay direct. The matrix is intentionally read-only
# in A3 (no fake routing knob), but it does not remove any existing capability.
_PROVIDER_MATRIX = {"opencode/*": "broker", "*": "direct"}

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
# Written by the Zen broker (data plane) on every cooldown transition. It lets
# the web-api/dashboard report the SAME health the broker enforces, instead of
# a second, divergent in-process view.
_RUNTIME_STATE = _SETTINGS_FILE.parent / "proxy_runtime.json"
# Written by the broker's active canary (L2 POST+SSE / L3 sustained).
_CANARY_STATE = _SETTINGS_FILE.parent / "proxy_canary.json"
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


_runtime_cache: Dict[str, Any] = {"mtime": 0.0, "data": {}}


def _load_runtime_state() -> Dict[str, Any]:
    """Read the Zen broker's cooldown snapshot (mtime-cached).

    Missing/corrupt file -> empty dict. Never raises: the dashboard must keep
    working even if the data plane has not written its state yet.
    """
    try:
        st = _RUNTIME_STATE.stat()
    except OSError:
        return {}
    try:
        if st.st_mtime == _runtime_cache.get("mtime"):
            cached = _runtime_cache.get("data")
            return cached if isinstance(cached, dict) else {}
        data = json.loads(_RUNTIME_STATE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    _runtime_cache["mtime"] = st.st_mtime
    _runtime_cache["data"] = data
    return data


_canary_cache: Dict[str, Any] = {"mtime": 0.0, "data": {}}


def _load_canary_state() -> Dict[str, Any]:
    """Read the broker's canary snapshot (mtime-cached). Missing/corrupt -> {}."""
    try:
        st = _CANARY_STATE.stat()
    except OSError:
        return {}
    try:
        if st.st_mtime == _canary_cache.get("mtime"):
            cached = _canary_cache.get("data")
            return cached if isinstance(cached, dict) else {}
        data = json.loads(_CANARY_STATE.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}
    _canary_cache["mtime"] = st.st_mtime
    _canary_cache["data"] = data
    return data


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


def _direct_egress_ip() -> Optional[str]:
    """Host/bridge egress IP, cached. Used to detect transparent proxies."""
    now = time.time()
    cached = _DIRECT_IP_CACHE.get("ip")
    if cached and now - float(_DIRECT_IP_CACHE.get("at") or 0.0) < _DIRECT_IP_TTL_SECONDS:
        return str(cached)
    try:
        req = urllib.request.Request(
            "https://api.ipify.org?format=json",
            headers={"User-Agent": "batitong-plane-a/1"},
        )
        # Explicitly bypass environment proxies: this is the DIRECT baseline.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read(4096).decode("utf-8", "replace"))
        ip = str(data.get("ip") or "").strip()
        if ip:
            _DIRECT_IP_CACHE.update({"ip": ip, "at": now})
            return ip
    except Exception:
        pass
    return str(cached) if cached else None


def _proxy_exit_ip(proxy_url: str) -> Optional[str]:
    """Best-effort exit-IP attestation through an unauthenticated HTTP proxy.

    A proxy that can reach Zen but does NOT change the observed exit IP is
    useless for quota mitigation (transparent proxy). Authenticated proxies are
    skipped here because urllib does not consistently forward proxy userinfo;
    they are still fully verified by ``_verify_single_http_connect``.
    """
    if "@" in proxy_url:
        return None
    try:
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        opener = urllib.request.build_opener(handler)
        req = urllib.request.Request(
            "https://api.ipify.org?format=json",
            headers={"User-Agent": "batitong-plane-a/1"},
        )
        with opener.open(req, timeout=6.0) as resp:
            data = json.loads(resp.read(4096).decode("utf-8", "replace"))
        ip = str(data.get("ip") or "").strip()
        return ip or None
    except Exception:
        return None


class SmartProxyPool:
    """Thread-safe Direct-First + TLS-verified HTTP CONNECT proxy chain & worker."""

    def __init__(self, settings_path: Optional[Path] = None) -> None:
        self._lock = threading.Lock()
        self._settings_path = settings_path or _SETTINGS_FILE
        self._mode: str = self._default_env_mode()
        self._auto_public_sources: bool = self._default_env_auto_pool()
        self._custom_proxies_raw: str = ""
        # A3 policy. sticky=None means "inherit env/default"; True/False is an
        # explicit file-level override. This avoids silently disabling an
        # operator's BATITONG_ZEN_STICKY=1 env var.
        self._policy_sticky: Optional[bool] = None
        # None = inherit BATITONG_ZEN_STICKY_TTL_MS / default (tri-state).
        self._policy_sticky_ttl_ms: Optional[int] = None
        # Strict mode: only L2-proven exits are eligible. Default None (off) so
        # newly added proxies are not blocked before their first canary.
        self._policy_require_canary: Optional[bool] = None
        self._policy_extra: Dict[str, Any] = {}
        self._extra: Dict[str, Any] = {}
        self._needs_migration: bool = False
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
            try:
                raw_version = int(data.get("version") or 1)
            except (TypeError, ValueError):
                raw_version = 1
            self._needs_migration = raw_version < _SCHEMA_VERSION
            policy = data.get("policy")
            if isinstance(policy, dict):
                sticky = policy.get("sticky")
                if isinstance(sticky, bool):
                    self._policy_sticky = sticky
                elif sticky is None:
                    self._policy_sticky = None
                ttl = policy.get("sticky_ttl_ms")
                if isinstance(ttl, (int, float)):
                    self._policy_sticky_ttl_ms = max(
                        _MIN_STICKY_TTL_MS, min(_MAX_STICKY_TTL_MS, int(ttl))
                    )
                req_canary = policy.get("require_canary")
                if isinstance(req_canary, bool):
                    self._policy_require_canary = req_canary
                elif req_canary is None:
                    self._policy_require_canary = None
                known_policy = {
                    "sticky", "sticky_ttl_ms", "require_canary",
                    "allowed_schemes", "provider_matrix",
                }
                self._policy_extra = {
                    k: v for k, v in policy.items() if k not in known_policy
                }
            known_top = {
                "version", "mode", "auto_public_sources", "custom_proxies",
                "verified_proxies", "last_refresh", "last_checked_at",
                "last_candidate_count", "policy", "meta",
            }
            # Preserve operator/future keys so a schema save never silently
            # drops configuration we do not know about yet.
            self._extra = {k: v for k, v in data.items() if k not in known_top}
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
                            "exit_ip": str(item.get("exit_ip") or "") or None,
                            "ip_verified": bool(item.get("ip_verified")),
                        })
                self._verified = clean
            self._last_refresh = float(data.get("last_refresh") or 0.0)
            self._last_candidate_count = int(data.get("last_candidate_count") or 0)
        except Exception:
            pass

    def _save_persisted_unlocked(self) -> None:
        # Additive v2: keep every v1 field canonical so older readers and a
        # rollback keep working; `policy` and `meta` are the only additions.
        payload: Dict[str, Any] = dict(self._extra)
        payload.update({
            "version": _SCHEMA_VERSION,
            "mode": self._mode,
            "auto_public_sources": self._auto_public_sources,
            "custom_proxies": self._custom_proxies_raw,
            "verified_proxies": self._verified,
            "last_refresh": self._last_refresh,
            "last_checked_at": _utc_iso(self._last_refresh) if self._last_refresh > 0 else None,
            "last_candidate_count": self._last_candidate_count,
            "policy": {
                **self._policy_extra,
                "sticky": self._policy_sticky,
                "sticky_ttl_ms": self._policy_sticky_ttl_ms,
                "require_canary": self._policy_require_canary,
                "allowed_schemes": list(_ALLOWED_SCHEMES),
                "provider_matrix": dict(_PROVIDER_MATRIX),
            },
            "meta": {
                "schema": _SCHEMA_ID,
                "plane": "llm",
                "updated_at": _utc_iso(),
            },
        })
        try:
            self._settings_path.parent.mkdir(parents=True, exist_ok=True)
            # One-time rollback aid: preserve the pre-v2 file before the first
            # migration write. Never overwrite an existing backup.
            if self._needs_migration and self._settings_path.is_file():
                backup = self._settings_path.with_name(
                    self._settings_path.name + ".v1.bak"
                )
                if not backup.exists():
                    try:
                        shutil.copy2(self._settings_path, backup)
                        os.chmod(backup, 0o600)
                    except OSError:
                        pass
            tmp = self._settings_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            tmp.replace(self._settings_path)
            self._needs_migration = False
        except OSError:
            pass

    def update_config(
        self,
        mode: Optional[str] = None,
        auto_public_sources: Optional[bool] = None,
        custom_proxies: Optional[str] = None,
        sticky: Optional[bool] = None,
        sticky_ttl_ms: Optional[int] = None,
        require_canary: Optional[bool] = None,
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
            # None = leave unchanged (so an omitted form field never silently
            # disables an operator's env-level sticky setting).
            if sticky is not None:
                self._policy_sticky = bool(sticky)
            if sticky_ttl_ms is not None:
                try:
                    ttl = int(sticky_ttl_ms)
                except (TypeError, ValueError):
                    raise ValueError("sticky_ttl_ms must be an integer") from None
                self._policy_sticky_ttl_ms = max(
                    _MIN_STICKY_TTL_MS, min(_MAX_STICKY_TTL_MS, ttl)
                )
            if require_canary is not None:
                self._policy_require_canary = bool(require_canary)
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
        """Three-stage check: HTTP CONNECT + X.509 cert match + HTTP 200 /zen/v1/models JSON.

        Only ``http://`` proxies are eligible for Plane A. Authenticated proxies
        are probed with ``Proxy-Authorization`` instead of being blindly marked
        verified (the old behaviour let dead/unsupported exits into the pool).
        """
        if not proxy_url.startswith("http://"):
            return None
        parts = urlsplit(proxy_url)
        host = parts.hostname
        try:
            port = parts.port
        except ValueError:
            return None
        if not host or not port:
            return None
        proxy_auth: Optional[str] = None
        if parts.username is not None:
            creds = f"{unquote(parts.username)}:{unquote(parts.password or '')}"
            proxy_auth = base64.b64encode(creds.encode("utf-8")).decode("ascii")

        ctx = ssl.create_default_context()
        t0 = time.monotonic()
        sock: Optional[socket.socket] = None
        tls_sock: Optional[ssl.SSLSocket] = None
        try:
            sock = socket.create_connection((host, port), timeout=3.5)
            sock.settimeout(4.5)
            auth_line = (
                f"Proxy-Authorization: Basic {proxy_auth}\r\n"
                if proxy_auth
                else ""
            )
            connect_req = (
                f"CONNECT {_TARGET_HOST}:{_TARGET_PORT} HTTP/1.1\r\n"
                f"Host: {_TARGET_HOST}:{_TARGET_PORT}\r\n"
                f"Proxy-Connection: keep-alive\r\n"
                f"{auth_line}\r\n"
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

            # 1) Local dual-stack loopback forwarders are intentionally NOT
            #    probed here: they listen in the `opencode` host-network
            #    namespace, while this worker runs in the `web-api` bridge
            #    namespace, so 127.0.0.1 would test the wrong process and every
            #    candidate would fail with ECONNREFUSED. A broker-side checker
            #    (Plane A phase A1) will own this verification from the correct
            #    namespace; direct egress itself is handled natively by Bun.
            #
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

            # Stage D: exit-IP attestation. A proxy that can reach Zen but
            # still leaves from the host address is a transparent proxy and
            # cannot mitigate an IP-level quota. Best-effort: if attestation
            # itself fails (e.g. ipify blocked by the exit), keep the proxy
            # with ip_verified=false rather than dropping a possibly-good exit.
            direct_ip = _direct_egress_ip()
            if verified and direct_ip:
                def _attest(item: Dict[str, Any]) -> Dict[str, Any]:
                    ip = _proxy_exit_ip(item["url"])
                    item["exit_ip"] = ip
                    item["ip_verified"] = bool(ip)
                    item["transparent"] = bool(ip and ip == direct_ip)
                    return item

                with ThreadPoolExecutor(max_workers=min(8, len(verified))) as apool:
                    verified = list(apool.map(_attest, verified))
                verified = [item for item in verified if not item.get("transparent")]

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
            auto_pub = self._auto_public_sources
            custom_raw = self._custom_proxies_raw
            now = time.time()
            since_last = now - self._last_refresh if self._last_refresh > 0 else float("inf")
            healthy = sum(1 for e in self._verified if self._is_healthy(e["url"], now))
            already_refreshing = self._refreshing
            debounced = since_last < _REFRESH_MIN_GAP_SECONDS
        # Compute source presence WITHOUT re-acquiring the non-reentrant lock.
        # The previous `configured_explicit_proxies()` call inside the block
        # deadlocked the watchdog (and the FastAPI event loop) whenever public
        # sources were disabled.
        has_sources = (
            bool(auto_pub)
            or bool(_normalize_proxy_tokens(custom_raw))
            or bool(self.env_explicit_proxies())
        )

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

    def _effective_sticky(self) -> "tuple[bool, str]":
        """Resolve tri-state sticky: explicit file value > env > default."""
        if isinstance(self._policy_sticky, bool):
            return self._policy_sticky, "file"
        env = os.getenv("BATITONG_ZEN_STICKY")
        if env is not None:
            return env.strip() == "1", "env"
        return False, "default"

    def _effective_sticky_ttl(self) -> "tuple[int, str]":
        if isinstance(self._policy_sticky_ttl_ms, int):
            return self._policy_sticky_ttl_ms, "file"
        env = os.getenv("BATITONG_ZEN_STICKY_TTL_MS")
        if env:
            try:
                return max(
                    _MIN_STICKY_TTL_MS, min(_MAX_STICKY_TTL_MS, int(env))
                ), "env"
            except (TypeError, ValueError):
                pass
        return _DEFAULT_STICKY_TTL_MS, "default"

    def _effective_require_canary(self) -> "tuple[bool, str]":
        if isinstance(self._policy_require_canary, bool):
            return self._policy_require_canary, "file"
        env = os.getenv("BATITONG_ZEN_REQUIRE_CANARY")
        if env is not None:
            return env.strip() == "1", "env"
        return False, "default"

    def snapshot(self) -> Dict[str, Any]:
        """Structured state for `GET /api/v1/settings/proxies`.

        Health is the INTERSECTION of this process's bookkeeping and the live
        cooldown snapshot written by the Zen broker. Without the overlay the
        dashboard could show ``direct_healthy=true`` while the data plane had
        already parked DIRECT for an hour.
        """
        now = time.time()
        now_ms = now * 1000.0
        runtime = _load_runtime_state()
        try:
            rt_updated_ms = float(runtime.get("updated_at") or 0)
        except (TypeError, ValueError):
            rt_updated_ms = 0.0
        try:
            account_until_ms = float(runtime.get("account_cooldown_until") or 0)
        except (TypeError, ValueError):
            account_until_ms = 0.0
        rt_age_s = (
            int(round(now - rt_updated_ms / 1000.0)) if rt_updated_ms > 0 else None
        )
        # A fresh broker writes an empty snapshot on startup. Ignore anything
        # older than 2h: the longest possible cooldown is 1h.
        rt_fresh = (
            rt_updated_ms > 0 and (now_ms - rt_updated_ms) <= 2 * 3600 * 1000
        )
        rt_cooldowns = (
            runtime.get("cooldowns")
            if rt_fresh and isinstance(runtime.get("cooldowns"), dict)
            else {}
        )
        account_cd = (
            max(0, int(round((account_until_ms - now_ms) / 1000.0)))
            if rt_fresh and account_until_ms > 0
            else 0
        )

        canary = _load_canary_state()
        try:
            canary_updated_ms = float(canary.get("updated_at") or 0)
        except (TypeError, ValueError):
            canary_updated_ms = 0.0
        try:
            canary_last_cycle_ms = float(canary.get("last_cycle_at") or 0)
        except (TypeError, ValueError):
            canary_last_cycle_ms = 0.0
        canary_age_s = (
            int(round(now - canary_updated_ms / 1000.0))
            if canary_updated_ms > 0
            else None
        )
        canary_fresh = (
            canary_updated_ms > 0
            and (now_ms - canary_updated_ms) <= 2 * 3600 * 1000
        )
        canary_proxies = (
            canary.get("proxies")
            if canary_fresh and isinstance(canary.get("proxies"), dict)
            else {}
        )

        def _canary_fields(url: str) -> Dict[str, Any]:
            raw = canary_proxies.get(url)
            entry = raw if isinstance(raw, dict) else {}
            try:
                until_ms = float(entry.get("quarantined_until") or 0)
            except (TypeError, ValueError):
                until_ms = 0.0
            try:
                checked_ms = float(entry.get("last_checked_at") or 0)
            except (TypeError, ValueError):
                checked_ms = 0.0
            quarantined = until_ms > now_ms
            status = "unchecked"
            if checked_ms > 0:
                if quarantined or entry.get("l2_ok") is False:
                    status = "failed"
                elif entry.get("l2_ok") is True:
                    status = "degraded" if entry.get("l3_ok") is False else "ok"
            return {
                "canary_ok": entry.get("l2_ok"),
                "canary_l3_ok": entry.get("l3_ok"),
                "canary_status": status,
                "canary_ttfb_ms": entry.get("ttfb_ms"),
                "canary_score": entry.get("score"),
                "canary_checked_at": (
                    _utc_iso(checked_ms / 1000.0) if checked_ms > 0 else None
                ),
                "canary_quarantined": quarantined,
                "canary_quarantine_remaining_s": (
                    max(0, int(round((until_ms - now_ms) / 1000.0)))
                    if quarantined
                    else 0
                ),
            }

        def _runtime_remaining(key: str) -> int:
            try:
                until = float(rt_cooldowns.get(key) or 0)
            except (TypeError, ValueError):
                return 0
            return max(0, int(round((until - now_ms) / 1000.0)))

        sticky_effective, sticky_source = self._effective_sticky()
        sticky_ttl_ms, sticky_ttl_source = self._effective_sticky_ttl()
        require_canary, require_canary_source = self._effective_require_canary()

        with self._lock:
            entries = []
            for idx, e in enumerate(self._verified):
                wapi_cd = max(
                    0, int(round(self._cooldown_until.get(e["url"], 0.0) - now))
                )
                rt_cd = _runtime_remaining(e["url"])
                canary_fields = _canary_fields(e["url"])
                entries.append(
                    {
                        "id": idx,
                        "url": _mask_proxy_url(e["url"]),
                        "rtt_ms": e["rtt_ms"],
                        "source": e["source"],
                        # "healthy" means routable: not cooled down AND not a
                        # recorded canary failure (re-admitted only by a fresh
                        # successful canary, matching the data-plane rule).
                        "healthy": (
                            wapi_cd == 0
                            and rt_cd == 0
                            and canary_fields.get("canary_ok") is not False
                        ),
                        "cooldown_remaining_s": max(wapi_cd, rt_cd),
                        "runtime_cooldown_remaining_s": rt_cd,
                        "failures": self._fail_counts.get(e["url"], 0),
                        "verified_at": _utc_iso(e["verified_at"]) if e.get("verified_at") else None,
                        "exit_ip": e.get("exit_ip"),
                        "ip_verified": bool(e.get("ip_verified")),
                        **canary_fields,
                    }
                )
            wapi_direct_cd = max(
                0, int(round(self._cooldown_until.get("DIRECT", 0.0) - now))
            )
            direct_cd = max(wapi_direct_cd, _runtime_remaining("DIRECT"))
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
            "version": _SCHEMA_VERSION,
            "schema": _SCHEMA_ID,
            "policy": {
                "sticky": self._policy_sticky,
                "sticky_effective": sticky_effective,
                "sticky_source": sticky_source,
                "sticky_ttl_ms": sticky_ttl_ms,
                "sticky_ttl_source": sticky_ttl_source,
                "require_canary": self._policy_require_canary,
                "require_canary_effective": require_canary,
                "require_canary_source": require_canary_source,
                "allowed_schemes": list(_ALLOWED_SCHEMES),
                "provider_matrix": dict(_PROVIDER_MATRIX),
            },
            "strategy": "direct-first-tls-verified-connect",
            "auto_public_sources": auto_pub,
            "custom_proxies": custom_raw,
            "custom_count": len(_normalize_proxy_tokens(custom_raw)),
            "direct_healthy": direct_cd == 0,
            "direct_cooldown_remaining_s": direct_cd,
            "runtime_state_age_s": rt_age_s,
            "account_cooldown_remaining_s": account_cd,
            "canary_age_s": canary_age_s,
            "canary_last_cycle_at": (
                _utc_iso(canary_last_cycle_ms / 1000.0)
                if canary_fresh and canary_last_cycle_ms > 0
                else None
            ),
            "canary_last_trigger": canary.get("last_trigger") if canary_fresh else None,
            "canary_checked_count": sum(
                1 for e in entries if e.get("canary_checked_at")
            ),
            "canary_healthy_count": sum(
                1
                for e in entries
                if e.get("canary_ok") and not e.get("canary_quarantined")
            ),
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
