"""
CVE Lookup Workflow — deterministic vulnerability intelligence (NVD).

When the environment/tech is fingerprinted (nmap -sV product+version, httpx tech),
query the free NVD API 2.0 by product keyword to surface known CVEs + CVSS as
attack-vector seeds. This is the no-AI, reproducible mirror of the cve-mcp-server
intelligence the AI/hybrid stage orchestrates (triage_cve / EPSS / KEV / PoC).
"""

import json
import re
import urllib.parse
from typing import Dict, Any, List

from src.tools.workflows.base import BaseWorkflow

_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_KEV = ("https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json")
# Generic words that must NOT drive an env<->KEV match (too broad to be meaningful).
_TOK_STOP = {
    "server", "http", "https", "httpd", "software", "system", "service", "edition",
    "community", "enterprise", "manager", "gateway", "secure", "connect", "version",
    "web", "application", "appliance", "framework", "runtime", "linux", "windows",
    "online", "cloud", "portal", "access", "network", "security", "client", "agent",
}


class CveLookupWorkflow(BaseWorkflow):
    """NVD keyword CVE lookup for fingerprinted technologies (deterministic)."""

    def lookup_cves(self, technologies: List[str], per_tech: int = 5,
                    min_cvss: float = 0.0, timeout: int = 150) -> Dict[str, Any]:
        """Query NVD for each technology string (e.g. 'Apache httpd 2.4.7'); returns
        the CVEs ranked by CVSS, with KEV flags, as suspected attack-vector seeds."""
        techs: List[str] = []
        for t in (technologies or []):
            if isinstance(t, str) and t.strip() and len(t.strip()) >= 3:
                techs.append(t.strip())
        techs = list(dict.fromkeys(techs))[:12]
        steps: Dict[str, Any] = {}
        if not techs:
            return self.create_result_dict("lookup_cves", techs, steps,
                                           {"error": "no technologies", "cve_count": 0})
        per_call = max(20, int(timeout / len(techs)))
        all_cves: List[Dict[str, Any]] = []
        for idx, tech in enumerate(techs):
            kw = urllib.parse.quote_plus(tech)
            url = f"{_NVD}?keywordSearch={kw}&resultsPerPage={per_tech}"
            out = f"/tmp/cve_lookup_{idx}.json"
            # Use NVD_API_KEY from the toolbox env when set (50 vs 5 req/30s); the
            # ${VAR:+...} expands to nothing when the key is absent (anonymous tier).
            cmd = (f"curl -s --max-time {per_call} "
                   f"${{NVD_API_KEY:+-H apiKey:$NVD_API_KEY}} '{url}' -o {out}; "
                   f"test -s {out} && cat {out} || echo '{{}}'")
            _ok, _, raw = self.execute_step(
                step_name=f"NVD CVE lookup ({tech})", command=cmd,
                timeout=per_call + 15, parse_json=False)
            try:
                i0 = (raw or "").find("{")
                data = json.loads(raw[i0:]) if i0 >= 0 else {}
            except Exception:
                data = {}
            for item in (data.get("vulnerabilities") or [])[:per_tech]:
                cve = item.get("cve") or {}
                cid = cve.get("id")
                if not cid:
                    continue
                score, sev, vector = _cvss(cve)
                if score < min_cvss:
                    continue
                desc = ""
                for d in (cve.get("descriptions") or []):
                    if d.get("lang") == "en":
                        desc = d.get("value", "")
                        break
                all_cves.append({
                    "cve_id": cid, "technology": tech, "cvss": score, "severity": sev,
                    "vector": vector, "kev": bool(cve.get("cisaExploitAdd")),
                    "description": desc[:300],
                })
        # dedupe by cve_id (keep highest cvss), rank by KEV then CVSS
        best: Dict[str, Dict[str, Any]] = {}
        for c in all_cves:
            cur = best.get(c["cve_id"])
            if cur is None or c["cvss"] > cur["cvss"]:
                best[c["cve_id"]] = c
        ranked = sorted(best.values(), key=lambda c: (c["kev"], c["cvss"]), reverse=True)
        steps["nvd"] = {"success": True, "cve_count": len(ranked), "findings": ranked[:100]}
        summary = {
            "cve_count": len(ranked),
            "critical": len([c for c in ranked if c["cvss"] >= 9.0]),
            "high": len([c for c in ranked if 7.0 <= c["cvss"] < 9.0]),
            "kev": len([c for c in ranked if c["kev"]]),
            "technologies": techs,
            "top_cves": [f"{c['cve_id']} CVSS {c['cvss']} {c['severity']}"
                         f"{' [KEV]' if c['kev'] else ''} <- {c['technology']}"
                         for c in ranked[:20]],
        }
        return self.create_result_dict("lookup_cves", techs, steps, summary)

    def check_trending(self, technologies: List[str], days: int = 7,
                       timeout: int = 60) -> Dict[str, Any]:
        """Cross-match the fingerprinted env against the LATEST actively-exploited
        CVEs (CISA KEV additions within `days`): returns the recently-weaponized CVEs
        whose vendor/product overlaps this host's stack, so the pipeline adjusts to
        fresh CVE updates relevant to the target."""
        techs = [t.strip() for t in (technologies or [])
                 if isinstance(t, str) and t.strip()]
        steps: Dict[str, Any] = {}
        if not techs:
            return self.create_result_dict("check_trending", techs, steps,
                                           {"error": "no technologies", "matches": 0})
        import datetime as _dt
        cut = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)).strftime("%Y-%m-%d")
        out = "/tmp/kev_catalog.json"
        # The KEV catalog is ~1.8 MB; filter to the recent window IN the toolbox with
        # jq so only the small subset crosses back (a raw cat gets truncated).
        jq_filter = ('[.vulnerabilities[] | select(.dateAdded >= "' + cut + '") | '
                     '{cveID,vendorProject,product,vulnerabilityName,dateAdded,'
                     'knownRansomwareCampaignUse}]')
        cmd = (f"curl -s --max-time {timeout} '{_KEV}' -o {out}; "
               f"test -s {out} && jq -cM '{jq_filter}' {out} || echo '[]'")
        _ok, _, raw = self.execute_step(
            step_name="CISA KEV fetch", command=cmd, timeout=timeout + 15, parse_json=False)
        try:
            i0 = (raw or "").find("[")
            recent = json.loads(raw[i0:]) if i0 >= 0 else []
        except Exception:
            recent = []
        if not isinstance(recent, list):
            recent = []

        def _toks(s: str) -> set:
            return {w for w in re.split(r"[^a-z0-9]+", (s or "").lower())
                    if len(w) >= 4 and w not in _TOK_STOP and not w.isdigit()}

        tech_tokens: set = set()
        for t in techs:
            tech_tokens |= _toks(t)
        matches: List[Dict[str, Any]] = []
        for e in recent:
            kt = _toks(f"{e.get('vendorProject', '')} {e.get('product', '')}")
            hit = kt & tech_tokens
            if hit:
                matches.append({
                    "cve_id": e.get("cveID"), "vendor": e.get("vendorProject"),
                    "product": e.get("product"), "name": e.get("vulnerabilityName"),
                    "date_added": e.get("dateAdded"),
                    "ransomware": str(e.get("knownRansomwareCampaignUse", "")).lower() == "known",
                    "matched_on": sorted(hit),
                })
        steps["kev"] = {"success": True, "recent_kev": len(recent), "matches": len(matches)}
        summary = {
            "matches": len(matches), "recent_kev": len(recent), "window_days": days,
            "technologies": techs, "items": matches[:20],
        }
        return self.create_result_dict("check_trending", techs, steps, summary)


def _cvss(cve: Dict[str, Any]):
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(key)
        if arr:
            data = arr[0].get("cvssData") or {}
            sev = (data.get("baseSeverity") or arr[0].get("baseSeverity") or "").upper()
            try:
                score = float(data.get("baseScore") or 0.0)
            except (TypeError, ValueError):
                score = 0.0
            return score, sev, data.get("vectorString", "")
    return 0.0, "", ""
