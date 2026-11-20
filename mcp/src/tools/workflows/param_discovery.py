"""
Parameter Discovery Workflow (arjun)

Finds HIDDEN / undeclared query + body parameters on endpoints (s0md3v/arjun) — the
injection surface that is NOT in the OpenAPI spec or the crawl. Feeds the AI/hybrid
stage the real parameter names to fuzz (SQLi / XSS / SSRF / IDOR / mass-assignment).
Active but non-destructive (parameter probing), so it belongs to the recon boundary.
"""

import json
from typing import Dict, Any, List

from src.tools.workflows.base import BaseWorkflow


class ParamDiscoveryWorkflow(BaseWorkflow):
    """Hidden HTTP parameter discovery via arjun."""

    def discover_parameters(self, urls: List[str], max_urls: int = 6,
                            timeout: int = 240) -> Dict[str, Any]:
        targets = [u for u in (urls or []) if isinstance(u, str) and u][:max_urls]
        steps: Dict[str, Any] = {}
        if not targets:
            return self.create_result_dict("discover_parameters", [], steps,
                                           {"error": "no urls", "param_count": 0})
        d = "/opt/batitong/out/param_discovery"
        out = f"{d}/arjun.json"
        url_lines = "\n".join(u.replace("'", "") for u in targets)
        cmd = (
            f"rm -rf {d}; mkdir -p {d}; "
            f"printf '%s\\n' '{url_lines}' > {d}/urls.txt; "
            f"arjun -i {d}/urls.txt -oJ {out} -t 15 -T 10 --stable >/dev/null 2>&1; "
            f"test -s {out} && cat {out} || echo '{{}}'"
        )
        _ok, _, raw = self.execute_step(
            step_name=f"arjun parameter discovery ({len(targets)} url(s))",
            command=cmd, timeout=timeout + 20, parse_json=False)
        try:
            i0 = (raw or "").find("{")
            data = json.loads(raw[i0:]) if i0 >= 0 else {}
        except Exception:
            data = {}
        # arjun -oJ shape varies by version: {url: [params]} OR {url: {"params":[...],
        # "method":"GET"}}. Handle both; ignore anything else.
        results: List[Dict[str, Any]] = []
        if isinstance(data, dict):
            for u, info in data.items():
                params: List[str] = []
                method = "GET"
                if isinstance(info, list):
                    params = [str(p) for p in info]
                elif isinstance(info, dict):
                    params = [str(p) for p in (info.get("params") or [])]
                    method = str(info.get("method") or "GET")
                if params:
                    results.append({"url": u, "params": params[:40], "method": method})
        total_params = sum(len(r["params"]) for r in results)
        steps["arjun"] = {"success": True, "urls_with_params": len(results),
                          "param_count": total_params, "findings": results[:100]}
        summary = {
            "param_count": total_params, "urls_with_params": len(results),
            "sample": [f"{r['url']} [{r['method']}]: {', '.join(r['params'][:8])}"
                       for r in results[:15]],
        }
        return self.create_result_dict("discover_parameters", targets, steps, summary)
