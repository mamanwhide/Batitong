"""
Web Posture Workflow — WAF fingerprinting + client-side secret exposure.

- detect_waf: wafw00f tells the AI/hybrid stage whether a WAF fronts the target
  (shapes payload / bypass choice; reNgine waf_detection phase).
- scan_js_secrets: downloads the crawled JS bundles and runs gitleaks to surface
  hardcoded API keys / tokens / credentials (reNgine osint + SecretFinder).
"""

import json
import shlex
from typing import Dict, Any, List

from src.tools.workflows.base import BaseWorkflow


def _first_json(raw: str, opener: str):
    """Parse the FIRST JSON value at/after `opener`, ignoring trailing noise
    (wafw00f appends an ASCII banner after its JSON array)."""
    text = raw or ""
    i0 = text.find(opener)
    if i0 < 0:
        return None
    try:
        obj, _ = json.JSONDecoder().raw_decode(text[i0:])
        return obj
    except Exception:
        return None


class WebPostureWorkflow(BaseWorkflow):
    """WAF detection + JS secret exposure (deterministic web-layer posture)."""

    def detect_waf(self, targets: List[str], timeout: int = 120) -> Dict[str, Any]:
        hosts = [t for t in (targets or []) if isinstance(t, str) and t][:10]
        steps: Dict[str, Any] = {}
        if not hosts:
            return self.create_result_dict("detect_waf", targets or [], steps,
                                           {"error": "no targets", "waf_detected": 0})
        per = max(15, int(timeout / len(hosts)))
        results: List[Dict[str, Any]] = []
        for idx, t in enumerate(hosts):
            url = t if t.startswith(("http://", "https://")) else f"https://{t}"
            url_q = shlex.quote(url)
            out = f"/tmp/wafw00f_{idx}.json"
            cmd = (f"wafw00f {url_q} -f json -o {out} >/dev/null 2>&1; "
                   f"test -s {out} && cat {out} || echo '[]'")
            _ok, _, raw = self.execute_step(
                step_name=f"wafw00f ({url})", command=cmd, timeout=per + 15, parse_json=False)
            data = _first_json(raw, "[") or []
            for d in (data if isinstance(data, list) else []):
                waf = d.get("firewall") or (d.get("detected") and "detected")
                if waf and str(waf).lower() not in ("none", "generic", "false"):
                    results.append({"url": d.get("url") or url, "waf": waf,
                                    "manufacturer": d.get("manufacturer", "")})
        steps["wafw00f"] = {"success": True, "waf_count": len(results), "findings": results}
        summary = {"waf_detected": len(results),
                   "wafs": [f"{r['url']}: {r['waf']}" for r in results][:20]}
        return self.create_result_dict("detect_waf", hosts, steps, summary)

    def scan_js_secrets(self, js_urls: List[str], max_files: int = 40,
                        timeout: int = 180) -> Dict[str, Any]:
        urls = [u for u in (js_urls or []) if isinstance(u, str) and u][:max_files]
        steps: Dict[str, Any] = {}
        if not urls:
            return self.create_result_dict("scan_js_secrets", [], steps,
                                           {"error": "no js urls", "secret_count": 0})
        d = "/opt/batitong/out/js_secrets"
        url_lines = "\n".join(u.replace("'", "") for u in urls)
        cmd = (
            f"rm -rf {d}; mkdir -p {d}; "
            f"printf '%s\\n' '{url_lines}' > {d}/urls.txt; "
            f"n=0; while IFS= read -r u; do [ -n \"$u\" ] && "
            f"curl -s --max-time 12 \"$u\" -o \"{d}/js_$n.js\"; n=$((n+1)); done < {d}/urls.txt; "
            f"gitleaks detect --source {d} --no-git -f json -r {d}/report.json >/dev/null 2>&1; "
            f"test -s {d}/report.json && cat {d}/report.json || echo '[]'"
        )
        _ok, _, raw = self.execute_step(
            step_name=f"gitleaks JS secret scan ({len(urls)} bundles)",
            command=cmd, timeout=timeout, parse_json=False)
        data = _first_json(raw, "[") or []
        secrets: List[Dict[str, Any]] = []
        for s in (data if isinstance(data, list) else []):
            rule = s.get("RuleID") or s.get("Description") or "secret"
            match = (s.get("Match") or s.get("Secret") or "")[:120]
            secrets.append({"rule": rule, "match": match, "file": s.get("File", "")})
        steps["gitleaks"] = {"success": True, "secret_count": len(secrets),
                             "findings": secrets[:100]}
        rules = sorted({s["rule"] for s in secrets})
        summary = {"secret_count": len(secrets), "rules": rules[:20],
                   "files_scanned": len(urls),
                   "sample": [f"{s['rule']}: {s['match']}" for s in secrets[:15]]}
        return self.create_result_dict("scan_js_secrets", urls, steps, summary)
