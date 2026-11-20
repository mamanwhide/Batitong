"""
Content Discovery Workflow

Directory / file brute-force (reNgine dir_file_fuzz / Osmedeus scan-content). ffuf over
live hosts with a rich extension set + status matching, surfacing hidden admin / config /
backup / .git / .env paths that crawling alone misses.
"""

import json
from typing import Dict, Any, List

from src.tools.workflows.base import BaseWorkflow


class ContentDiscoveryWorkflow(BaseWorkflow):
    """Directory/file content discovery via ffuf (reNgine dir_file_fuzz phase)."""

    _EXT_ARG = ("-e .php,.bak,.old,.zip,.sql,.env,.json,.yaml,.yml,.conf,.config,"
                ".log,.txt,.asp,.aspx,.git,.gz")
    _MATCH = "200,204,301,302,307,401,403,405"
    _SENSITIVE = (".git", ".env", ".sql", ".bak", ".old", ".zip", ".gz", "backup",
                  "config", "admin", "phpinfo", "wp-config", ".log", "dump", ".conf")

    def fuzz_content(self, targets: List[str], wordlist: str = "common.txt",
                     extensions: bool = True, max_hosts: int = 6,
                     timeout: int = 240) -> Dict[str, Any]:
        """ffuf content discovery over the live hosts; returns discovered paths + the
        sensitive-file/dir subset."""
        hosts = [t for t in (targets or []) if isinstance(t, str) and t][:max_hosts]
        steps: Dict[str, Any] = {}
        if not hosts:
            return self.create_result_dict("fuzz_content", targets or [], steps,
                                           {"error": "no targets", "total_hits": 0})
        wl = f"/usr/share/seclists/Discovery/Web-Content/{wordlist}"
        ext_arg = self._EXT_ARG if extensions else ""
        per_host = max(30, int(timeout / len(hosts)) - 5)
        all_hits: List[Dict[str, Any]] = []
        for base in hosts:
            url = base if base.startswith(("http://", "https://")) else f"https://{base}"
            safe = (url.replace("https://", "").replace("http://", "")
                    .replace("/", "_").replace(":", "_"))
            out = f"/opt/batitong/out/content_discovery_{safe}/ffuf.json"
            self.docker_client.execute_command(
                f"mkdir -p /opt/batitong/out/content_discovery_{safe}", timeout=10)
            cmd = (f"ffuf -u {url}/FUZZ -w {wl} {ext_arg} -mc {self._MATCH} -ac -t 40 "
                   f"-maxtime {per_host} -of json -o {out} -s >/dev/null 2>&1; "
                   f"test -f {out} && cat {out} || echo '{{}}'")
            success, _, raw = self.execute_step(
                step_name=f"ffuf content discovery ({url})", command=cmd,
                timeout=per_host + 30, parse_json=False)
            try:
                i0 = (raw or "").find("{")
                data = json.loads(raw[i0:]) if i0 >= 0 else {}
            except Exception:
                data = {}
            for r in (data.get("results") or []):
                u = r.get("url") or ""
                sc = r.get("status")
                if u and sc:
                    all_hits.append({"url": u, "status": sc, "length": r.get("length"),
                                     "host": url.split("://", 1)[-1].split("/", 1)[0]})
        interesting = [h for h in all_hits
                       if any(k in h["url"].lower() for k in self._SENSITIVE)]
        steps["ffuf"] = {"success": True, "total_hits": len(all_hits), "findings": all_hits[:200]}
        summary = {
            "total_hits": len(all_hits),
            "interesting_count": len(interesting),
            "interesting": [h["url"] for h in interesting][:40],
            "sample": [f"{h['url']} [{h['status']}]" for h in all_hits[:30]],
        }
        return self.create_result_dict("fuzz_content", hosts, steps, summary)
