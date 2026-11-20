"""
Batitong — Mobile Offsec Analyzer

Native mobile analysis engine. Every operation runs INSIDE the `batitong`
toolbox container via the shared GenericExecutor (docker exec), exactly like
the other Batitong tool integrations. No external MCP servers, no host-local
dependencies — the tools (adb / frida / jadx / apktool / mitmproxy / objection)
are baked into the container image.

Design contract:
  - All commands are whitelisted in GenericExecutor.allowed_tools.
  - Heavy multi-step flows (e.g. frida-server provisioning) use execute_script.
  - Every method returns a JSON-serializable dict for the MCP layer.
"""

from __future__ import annotations

import re
import shlex
from typing import Any, Dict, List, Optional

from src.tools.core.executor import GenericExecutor


# Android hardware key codes (adb input keyevent)
KEYCODES = {
    "back": 4,
    "home": 3,
    "recents": 187,
    "power": 26,
    "enter": 66,
    "volume_up": 24,
    "volume_down": 25,
}

# Secret / URL grep patterns for static analysis
_SECRET_RE = (
    r"(api[_-]?key|secret|password|passwd|token|bearer|firebase|"
    r"aws_access_key|aws_secret|BEGIN [A-Z ]+PRIVATE KEY|"
    r"AIza[0-9A-Za-z_\-]{35}|sk_live_[0-9A-Za-z]+|ghp_[0-9A-Za-z]+)"
)
_URL_RE = r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"


class MobileAnalyzer:
    """Native Android/iOS mobile offsec operations inside the toolbox."""

    def __init__(self, executor: GenericExecutor):
        self.executor = executor

    # ------------------------------------------------------------------
    # low-level helpers
    # ------------------------------------------------------------------
    def _run(self, command: str, timeout: int = 120) -> Dict[str, Any]:
        """Run a single whitelisted command in the batitong container."""
        out = self.executor.execute(command=command, timeout=timeout)
        er = out.execution_result
        return {
            "command": command,
            "stdout": out.raw_output or "",
            "stderr": er.stderr or "",
            "exit_code": er.exit_code,
            "duration": round(er.duration, 2),
            "ok": er.exit_code == 0,
        }

    def _run_script(self, script: str, name: str, timeout: int = 300) -> Dict[str, Any]:
        """Run a multi-line bash script in the container (for multi-step flows)."""
        out = self.executor.execute_script(
            script_content=script, script_name=name, timeout=timeout
        )
        er = out.execution_result
        return {
            "stdout": out.raw_output or "",
            "stderr": er.stderr or "",
            "exit_code": er.exit_code,
            "ok": er.exit_code == 0,
        }

    @staticmethod
    def _valid_serial(serial: str) -> bool:
        return bool(re.match(r"^[A-Za-z0-9:._\-]{3,64}$", serial or ""))

    @staticmethod
    def _valid_package(package: str) -> bool:
        return bool(re.match(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$", package or ""))

    # ------------------------------------------------------------------
    # device discovery
    # ------------------------------------------------------------------
    def list_devices(self) -> Dict[str, Any]:
        """`adb devices -l` + per-device root / frida enrichment."""
        res = self._run("adb devices -l", timeout=20)
        devices: List[Dict[str, Any]] = []
        for line in res["stdout"].splitlines():
            line = line.strip()
            if not line or line.startswith("List of devices"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            serial, state = parts[0], parts[1]
            attrs = {}
            for tok in parts[2:]:
                if ":" in tok:
                    k, _, v = tok.partition(":")
                    attrs[k] = v
            dev = {
                "serial": serial,
                "state": state,
                "model": attrs.get("model", attrs.get("product", serial)),
                "product": attrs.get("product", ""),
                "transport": attrs.get("transport_id", ""),
                "rooted": None,
                "frida_ready": None,
            }
            if state == "device":
                dev["rooted"] = self._is_rooted(serial)
                dev["frida_ready"] = self._is_frida_running(serial)
            devices.append(dev)
        return {"ok": res["ok"], "devices": devices, "count": len(devices),
                "raw": res["stdout"], "stderr": res["stderr"]}

    def _is_rooted(self, serial: str) -> bool:
        r = self._run(f"adb -s {shlex.quote(serial)} shell id", timeout=15)
        return "uid=0" in r["stdout"]

    def _is_frida_running(self, serial: str) -> bool:
        r = self._run(f"adb -s {shlex.quote(serial)} shell ps -A", timeout=15)
        return "frida-server" in r["stdout"]

    def device_info(self, serial: str) -> Dict[str, Any]:
        """Key device properties via getprop."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        props = {
            "manufacturer": "ro.product.manufacturer",
            "model": "ro.product.model",
            "android_version": "ro.build.version.release",
            "sdk": "ro.build.version.sdk",
            "abi": "ro.product.cpu.abi",
            "security_patch": "ro.build.version.security_patch",
            "build_type": "ro.build.type",
        }
        info: Dict[str, str] = {}
        for key, prop in props.items():
            r = self._run(f"adb -s {s} shell getprop {prop}", timeout=15)
            info[key] = r["stdout"].strip()
        return {"ok": True, "serial": serial, "info": info}

    # ------------------------------------------------------------------
    # static analysis (Android)
    # ------------------------------------------------------------------
    def static_analysis(self, apk_path: str) -> Dict[str, Any]:
        """
        jadx decompile + secret/URL grep + aapt manifest summary.
        Returns a structured finding set (not yet pushed to the dashboard —
        the agent decides severity and pushes via dashboard_push_finding).
        """
        apk = shlex.quote(apk_path)
        out_dir = "/tmp/jadx-out"

        # 1) Manifest + package metadata. Prefer aapt; fall back to apktool when
        #    aapt is not in the image (jadx/apktool are always baked in). This
        #    keeps package/permissions extraction working regardless of aapt.
        pkg = ""
        perms: List[str] = []
        manifest_raw = ""
        manifest_source = "aapt"
        badging = self._run(f"aapt dump badging {apk}", timeout=60)
        if badging["ok"] and badging["stdout"].strip():
            manifest_raw = badging["stdout"]
            m = re.search(r"package: name='([^']+)'", manifest_raw)
            if m:
                pkg = m.group(1)
            perms = re.findall(r"uses-permission: name='([^']+)'", manifest_raw)
        else:
            # aapt unavailable → decode just the manifest with apktool (resources
            # only, no smali) and parse the human-readable AndroidManifest.xml.
            manifest_source = "apktool"
            mani_dir = "/tmp/apktool-mani"
            self._run(
                f"rm -rf {mani_dir}; apktool d -s -f {apk} -o {mani_dir} "
                f"2>/dev/null; echo done",
                timeout=180,
            )
            mani = self._run(f"cat {mani_dir}/AndroidManifest.xml", timeout=30)
            manifest_raw = mani["stdout"]
            pm = re.search(r'package="([^"]+)"', manifest_raw)
            if pm:
                pkg = pm.group(1)
            perms = re.findall(
                r'uses-permission[^>]*android:name="([^"]+)"', manifest_raw
            )

        # 3) Decompile with jadx
        decompile = self._run(
            f"jadx -d {out_dir} {apk} --no-res 2>/dev/null; echo done",
            timeout=300,
        )

        # 4) Secret grep across decompiled sources
        secrets = self._run(
            f"grep -rEoi \"{_SECRET_RE}\" {out_dir}/ --include='*.java' 2>/dev/null "
            f"| sort -u | head -100",
            timeout=90,
        )

        # 5) URL / endpoint grep
        urls = self._run(
            f"grep -rEo \"{_URL_RE}\" {out_dir}/ --include='*.java' 2>/dev/null "
            f"| grep -viE 'schemas.android.com|w3.org|apache.org|google.com/apis' "
            f"| sort -u | head -100",
            timeout=90,
        )

        return {
            "ok": decompile["ok"],
            "package": pkg,
            "permissions": perms,
            "manifest_source": manifest_source,
            "manifest_raw": manifest_raw[:4000],
            "secrets": [s for s in secrets["stdout"].splitlines() if s.strip()],
            "urls": [u for u in urls["stdout"].splitlines() if u.strip()],
            "jadx_out": out_dir,
        }

    # ------------------------------------------------------------------
    # app lifecycle
    # ------------------------------------------------------------------
    def install_apk(self, serial: str, apk_path: str) -> Dict[str, Any]:
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        return self._run(
            f"adb -s {shlex.quote(serial)} install -r {shlex.quote(apk_path)}",
            timeout=180,
        )

    def root_check(self, serial: str) -> Dict[str, Any]:
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        r = self._run(f"adb -s {shlex.quote(serial)} shell id", timeout=15)
        r["rooted"] = "uid=0" in r["stdout"]
        return r

    def root_device(self, serial: str) -> Dict[str, Any]:
        """
        Attempt to gain root. For emulators/AVD `adb root` works directly.
        Physical devices need Magisk (manual) — reported as guidance.
        """
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        script = f"""
set -e
adb -s {s} root 2>&1 || true
sleep 2
adb -s {s} wait-for-device
adb -s {s} remount 2>&1 || true
adb -s {s} shell id
"""
        res = self._run_script(script, "adb_root.sh", timeout=60)
        res["rooted"] = "uid=0" in res["stdout"]
        if not res["rooted"]:
            res["guidance"] = (
                "adb root failed — physical device likely needs Magisk. "
                "Pull boot.img, patch with Magisk, fastboot flash. Manual step."
            )
        return res

    # ------------------------------------------------------------------
    # frida
    # ------------------------------------------------------------------
    def setup_frida(self, serial: str, frida_version: str = "") -> Dict[str, Any]:
        """
        Provision frida-server on the device: detect ABI, download the matching
        frida-server release, push, chmod, and launch it in the background.
        """
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        ver = frida_version.strip()
        script = f"""
set -e
SERIAL={s}
VER="{ver}"
[ -z "$VER" ] && VER=$(frida --version 2>/dev/null | tr -d '[:space:]')
[ -z "$VER" ] && {{ echo "frida-tools not installed in container"; exit 1; }}
ABI=$(adb -s $SERIAL shell getprop ro.product.cpu.abi | tr -d '[:space:]')
case "$ABI" in
  arm64*) FARCH=arm64 ;;
  armeabi*) FARCH=arm ;;
  x86_64) FARCH=x86_64 ;;
  x86) FARCH=x86 ;;
  *) FARCH=arm64 ;;
esac
echo "[frida] version=$VER abi=$ABI farch=$FARCH"
URL="https://github.com/frida/frida/releases/download/$VER/frida-server-$VER-android-$FARCH.xz"
curl -fsSL "$URL" -o /tmp/frida-server.xz
xz -d -f /tmp/frida-server.xz
adb -s $SERIAL push /tmp/frida-server /data/local/tmp/frida-server
adb -s $SERIAL shell chmod 755 /data/local/tmp/frida-server
adb -s $SERIAL shell "killall frida-server 2>/dev/null || true"
adb -s $SERIAL shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"
sleep 2
adb -s $SERIAL shell ps -A | grep frida-server && echo "[frida] running" || echo "[frida] not detected"
"""
        return self._run_script(script, "setup_frida.sh", timeout=300)

    def run_frida_script(
        self, serial: str, target: str, script_content: str, spawn: bool = False
    ) -> Dict[str, Any]:
        """Run an arbitrary Frida JS script against a running/spawned app."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        tgt = shlex.quote(target)
        # write the script to a temp file inside the container
        b64 = script_content.encode("utf-8").hex()
        mode = "-f" if spawn else "-n"
        script = f"""
set -e
printf '%s' "{b64}" | xxd -r -p > /tmp/frida_script.js
timeout 60 frida -U {mode} {tgt} -l /tmp/frida_script.js --runtime=v8 {"--no-pause" if spawn else ""} 2>&1 | head -400
"""
        return self._run_script(script, "run_frida.sh", timeout=90)

    def ssl_unpin(self, serial: str, package: str) -> Dict[str, Any]:
        """Disable SSL pinning via objection (requires frida-server running)."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        if not self._valid_package(package):
            return {"ok": False, "error": "invalid package name"}
        return self._run(
            f"timeout 40 objection -g {shlex.quote(package)} explore "
            f"--startup-command 'android sslpinning disable' 2>&1 | head -80",
            timeout=60,
        )

    # ------------------------------------------------------------------
    # traffic
    # ------------------------------------------------------------------
    def setup_proxy(self, serial: str, proxy_host: str, proxy_port: int = 8082) -> Dict[str, Any]:
        """Point the device global HTTP proxy at mitmdump and start capture."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        host = shlex.quote(proxy_host)
        port = int(proxy_port)
        script = f"""
set -e
adb -s {s} shell settings put global http_proxy {host}:{port}
mkdir -p /tmp/mobile
nohup mitmdump --listen-port {port} --ssl-insecure -w /tmp/mobile/traffic.mitm \
  >/tmp/mobile/mitm.log 2>&1 &
sleep 2
echo "[proxy] device proxy -> {host}:{port}; mitmdump PID $!"
"""
        return self._run_script(script, "setup_proxy.sh", timeout=30)

    def teardown_proxy(self, serial: str) -> Dict[str, Any]:
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        script = f"""
adb -s {s} shell settings put global http_proxy :0
killall mitmdump 2>/dev/null || true
echo "[proxy] torn down"
"""
        return self._run_script(script, "teardown_proxy.sh", timeout=20)

    def dump_traffic(self, lines: int = 200) -> Dict[str, Any]:
        """Read captured flows from the mitmdump log."""
        return self._run(
            f"cat /tmp/mobile/mitm.log 2>/dev/null | tail -n {int(lines)}",
            timeout=30,
        )

    # ------------------------------------------------------------------
    # runtime data
    # ------------------------------------------------------------------
    def capture_logcat(self, serial: str, package: str = "", lines: int = 500) -> Dict[str, Any]:
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        n = int(lines)
        cmd = f"adb -s {s} logcat -d | tail -n {n}"
        return self._run(cmd, timeout=40)

    def pull_app_data(self, serial: str, package: str) -> Dict[str, Any]:
        """Read SharedPreferences + list app files via run-as (debuggable apps)."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        if not self._valid_package(package):
            return {"ok": False, "error": "invalid package name"}
        s = shlex.quote(serial)
        pkg = shlex.quote(package)
        script = f"""
echo "=== shared_prefs ==="
adb -s {s} shell "run-as {pkg} cat /data/data/{package}/shared_prefs/*.xml 2>/dev/null" || echo "(no shared_prefs or not debuggable)"
echo "=== files ==="
adb -s {s} shell "run-as {pkg} find /data/data/{package}/ -type f 2>/dev/null" | head -100 || echo "(cannot list)"
"""
        return self._run_script(script, "pull_app_data.sh", timeout=60)

    def screenshot(self, serial: str, out_path: str = "") -> Dict[str, Any]:
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        dest = out_path or f"/tmp/mobile/screen_{serial.replace(':', '_')}.png"
        script = f"""
mkdir -p /tmp/mobile
adb -s {s} exec-out screencap -p > {shlex.quote(dest)}
ls -la {shlex.quote(dest)}
"""
        res = self._run_script(script, "screenshot.sh", timeout=30)
        res["path"] = dest
        return res

    def send_input(self, serial: str, input_type: str, **kwargs: Any) -> Dict[str, Any]:
        """Relay tap/swipe/keyevent/text to the device."""
        if not self._valid_serial(serial):
            return {"ok": False, "error": "invalid serial"}
        s = shlex.quote(serial)
        if input_type == "tap":
            x, y = int(kwargs["x"]), int(kwargs["y"])
            cmd = f"adb -s {s} shell input tap {x} {y}"
        elif input_type == "swipe":
            x, y = int(kwargs["x"]), int(kwargs["y"])
            x2, y2 = int(kwargs["x2"]), int(kwargs["y2"])
            dur = int(kwargs.get("duration", 300))
            cmd = f"adb -s {s} shell input swipe {x} {y} {x2} {y2} {dur}"
        elif input_type == "keyevent":
            kc = kwargs.get("keycode")
            if isinstance(kc, str):
                kc = KEYCODES.get(kc.lower(), 4)
            cmd = f"adb -s {s} shell input keyevent {int(kc)}"
        elif input_type == "text":
            cmd = f"adb -s {s} shell input text {shlex.quote(str(kwargs.get('text', '')))}"
        else:
            return {"ok": False, "error": f"unknown input type {input_type}"}
        return self._run(cmd, timeout=20)

    # ------------------------------------------------------------------
    # iOS (static only)
    # ------------------------------------------------------------------
    def ios_static(self, ipa_path: str) -> Dict[str, Any]:
        """Static IPA triage: unzip, strings grep, plist dump, linked frameworks."""
        ipa = shlex.quote(ipa_path)
        out = "/tmp/ipa-out"
        script = f"""
set -e
rm -rf {out}; mkdir -p {out}
unzip -o {ipa} -d {out} >/dev/null 2>&1
APP=$(find {out}/Payload -maxdepth 1 -name '*.app' | head -1)
echo "=== binary strings (secrets) ==="
BIN="$APP/$(basename "$APP" .app)"
strings "$BIN" 2>/dev/null | grep -iE '(api|secret|token|bearer|jwt|password|https?://)' | sort -u | head -80
echo "=== Info.plist ==="
plutil -convert json -o - "$APP/Info.plist" 2>/dev/null | head -60 || cat "$APP/Info.plist" | head -60
echo "=== linked frameworks ==="
otool -L "$BIN" 2>/dev/null | head -40 || echo "(otool unavailable)"
"""
        return self._run_script(script, "ios_static.sh", timeout=180)
