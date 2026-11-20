"""
Service Scan Workflow (deep infrastructure validation)

Validates discovered open ports with nmap: service + VERSION fingerprinting
(-sV) and SAFE vulnerability-detection NSE scripts (--script "vuln and safe").
This is the DETERMINISTIC depth layer for infrastructure — it CONFIRMS what is
actually running on a port and flags known-vulnerable services, WITHOUT running
intrusive/exploit modules (those belong to the AI/hybrid stage, with authorization).
"""

import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Union

from src.tools.workflows.base import BaseWorkflow


class ServiceScanWorkflow(BaseWorkflow):
    """
    Deep service + version + safe-vuln validation of open ports with nmap.

    Use after port_scan has found open ports: confirms the real service/version
    behind each port and runs SAFE NSE vuln scripts so a tool-reported port
    becomes a validated service finding.
    """

    def scan_services(
        self,
        targets: Union[str, List[str]],
        ports: str = "",
        vuln_scripts: bool = True,
        timeout: int = 600,
    ) -> Dict[str, Any]:
        """
        nmap service/version + safe NSE validation.

        Args:
            targets: Host(s) / IP(s) to scan (single or list).
            ports: Comma-separated port list to restrict the scan (e.g. "80,443,22").
                   Empty = nmap default top ports (-F fast list).
            vuln_scripts: Also run SAFE vuln-detection NSE scripts (--script "vuln and safe").
            timeout: Total timeout in seconds (nmap -sV + NSE is slow; default 600s).

        Returns:
            Standard result dict: per host:port service + version + NSE script hits,
            with `findings` carrying one entry per detected service.
        """
        steps: Dict[str, Any] = {}

        hosts = [targets] if isinstance(targets, str) else list(targets)
        # Strip scheme/path so a URL target reduces to a bare host for nmap.
        clean: List[str] = []
        for h in hosts:
            s = str(h).strip()
            for p in ("https://", "http://"):
                if s.startswith(p):
                    s = s[len(p):]
            s = s.split("/", 1)[0].split(":", 1)[0].strip()
            if s:
                clean.append(s)
        clean = list(dict.fromkeys(clean))
        if not clean:
            return self.create_result_dict("scan_services", targets, steps,
                                           {"error": "no valid hosts"})

        setup_timeout = 10
        scan_timeout = max(timeout - setup_timeout, 60)
        safe_hosts = "_".join(clean[:3]).replace(".", "_").replace(":", "_")
        workspace_dir = f"/opt/batitong/out/service_scan_{safe_hosts}"
        self.execute_step("Create workspace", f"mkdir -p {workspace_dir}",
                          timeout=setup_timeout, parse_json=False)

        hosts_file = f"{workspace_dir}/hosts.txt"
        escaped = [h.replace("'", "'\\''") for h in clean]
        self.docker_client.execute_command(
            f"echo '{chr(10).join(escaped)}' > {hosts_file}", timeout=setup_timeout)

        # -Pn (hosts already known live) -n (no DNS) --open (only open ports). SAFE NSE
        # only: no intrusive/DoS/exploit scripts run in the no-AI deterministic path.
        port_arg = f"-p {ports}" if ports and _safe_ports(ports) else "-F"
        script_arg = '--script "vuln and safe"' if vuln_scripts else "-sC"
        xml_out = f"{workspace_dir}/nmap.xml"
        nmap_cmd = (f"nmap -Pn -n -sV --version-intensity 4 --open {port_arg} {script_arg} "
                    f"-iL {hosts_file} -oX {xml_out} >/dev/null 2>&1; "
                    f"test -f {xml_out} && cat {xml_out} || echo ''")
        success, _, output = self.execute_step(
            step_name=f"nmap service+vuln scan ({len(clean)} host(s))",
            command=nmap_cmd, timeout=scan_timeout, parse_json=False,
        )

        findings = _parse_nmap_xml(output)
        vuln_hits = [f for f in findings if f.get("vuln_scripts")]
        steps["nmap_scan"] = {
            "success": success,
            "services_found": len(findings),
            "vulnerable_services": len(vuln_hits),
            "findings": findings,
        }

        services = sorted({f"{f['service']}" for f in findings if f.get("service")})
        summary = {
            "services_found": len(findings),
            "vulnerable_services": len(vuln_hits),
            "distinct_services": services[:30],
            "hosts_scanned": len(clean),
        }
        return self.create_result_dict("scan_services", targets, steps, summary)


# Only digits, commas and dashes may reach the nmap -p argument.
def _safe_ports(ports: str) -> bool:
    return bool(ports) and all(c.isdigit() or c in ",-" for c in str(ports))


def _parse_nmap_xml(xml_text: str) -> List[Dict[str, Any]]:
    """Parse nmap XML into one finding per open host:port (service + version + NSE)."""
    out: List[Dict[str, Any]] = []
    text = (xml_text or "").strip()
    start = text.find("<?xml")
    if start > 0:
        text = text[start:]
    if not text.startswith("<?xml") and "<nmaprun" not in text:
        return out
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        addr = ""
        for a in host.findall("address"):
            if a.get("addr"):
                addr = a.get("addr")
                if a.get("addrtype") == "ipv4":
                    break
        hostname = ""
        hn = host.find("hostnames/hostname")
        if hn is not None and hn.get("name"):
            hostname = hn.get("name")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port.get("portid", "")
            proto = port.get("protocol", "tcp")
            svc = port.find("service")
            service = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            scripts = []
            for sc in port.findall("script"):
                sid = sc.get("id", "")
                sout = (sc.get("output", "") or "").strip()
                if not sid:
                    continue
                vulnerable = "VULNERABLE" in sout or " CVE-" in f" {sout}" or sout.upper().startswith("CVE-")
                scripts.append({"id": sid, "output": sout[:600], "vulnerable": vulnerable})
            vuln_scripts = [s for s in scripts if s["vulnerable"]]
            out.append({
                "host": hostname or addr,
                "ip": addr,
                "port": portid,
                "protocol": proto,
                "service": service,
                "product": product,
                "version": version,
                "banner": " ".join(x for x in (product, version) if x),
                "scripts": scripts,
                "vuln_scripts": vuln_scripts,
            })
    return out
