"""
CIDR / IP-Range Reconnaissance Workflow

Fast port scanning and live-service discovery across an entire CIDR block
or ASN-derived IP range, instead of a single host. Naabu accepts CIDR
notation natively, so this is an IP-space-first recon entry point distinct
from the domain-first subdomain_discovery workflow.
"""

from typing import Dict, Any, Union, List
from src.tools.workflows.base import BaseWorkflow


class CidrReconWorkflow(BaseWorkflow):
    """
    IP-range-first reconnaissance: port scan a CIDR block, then verify
    live HTTP(S) services on discovered open ports.

    Use cases:
    - ASN/IP-range engagements with no domain name in scope
    - Finding forgotten or unlinked hosts inside an org's owned IP space
    """

    def scan_cidr(
        self,
        cidr: Union[str, List[str]],
        top_ports: int = 100,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Port scan a CIDR range and verify live HTTP(S) services.

        Workflow:
        1. Naabu port scan across the CIDR block(s) (75% of timeout)
        2. httpx HTTP service verification on discovered ports (25% of timeout)

        Args:
            cidr: Single CIDR block (e.g. "203.0.113.0/24") or list of blocks
            top_ports: 100 (fast), 1000 (thorough), or 0 for full scan
            timeout: Total timeout in seconds (default: 300s)

        Returns:
            Port scan results grouped by host, plus discovered HTTP(S) services
        """
        steps = {}

        if isinstance(cidr, str):
            cidrs = [cidr]
            cidr_str = cidr
        else:
            cidrs = cidr
            cidr_str = ",".join(cidrs[:3]) + ("..." if len(cidrs) > 3 else "")

        safe_cidr = cidr_str.replace("/", "_").replace(",", "_").replace(".", "_")
        workspace_dir = f"/opt/batitong/out/cidr_recon_{safe_cidr}"

        setup_timeout = 10
        remaining_timeout = max(timeout - setup_timeout, 60)
        naabu_timeout = int(remaining_timeout * 0.75)
        httpx_timeout = remaining_timeout - naabu_timeout

        self.execute_step(
            step_name="Create workspace",
            command=f"mkdir -p {workspace_dir}",
            timeout=setup_timeout,
            parse_json=False,
        )

        cidrs_file = f"{workspace_dir}/cidrs.txt"
        escaped_cidrs = [c.replace("'", "'\\''") for c in cidrs]
        self.docker_client.execute_command(
            f"echo '{chr(10).join(escaped_cidrs)}' > {cidrs_file}",
            timeout=setup_timeout
        )

        naabu_output = f"{workspace_dir}/naabu_output.json"
        top_ports_arg = self.normalize_top_ports(top_ports)

        success, findings, output = self.execute_step(
            step_name=f"CIDR port scanning ({len(cidrs)} range(s), top {top_ports} ports)",
            command=f"naabu -list {cidrs_file} -top-ports {top_ports_arg} -json -silent -o {naabu_output} && cat {naabu_output}",
            timeout=naabu_timeout,
            parse_json=True,
        )

        ports_by_host: Dict[str, List[int]] = {}
        all_ports = []
        all_hosts = set()

        for finding in findings:
            host = finding.get("host") or finding.get("ip") or "unknown"
            port = finding.get("port")

            all_hosts.add(host)
            if port:
                all_ports.append(port)
                ports_by_host.setdefault(host, []).append(port)

        steps["cidr_port_scan"] = {
            "success": success,
            "hosts_found": len(all_hosts),
            "ports_found": len(findings),
            "unique_ports": len(set(all_ports)),
            "by_host": ports_by_host,
            "findings": findings,
        }

        http_urls = []
        for host, ports in ports_by_host.items():
            for port in ports:
                if port in [80, 443, 8000, 8080, 8443, 8888]:
                    protocol = "https" if port in (443, 8443) else "http"
                    http_urls.append(f"{protocol}://{host}:{port}")

        if http_urls:
            httpx_input = f"{workspace_dir}/httpx_input.txt"
            self.docker_client.execute_command(
                f"echo '{chr(10).join(http_urls)}' > {httpx_input}",
                timeout=setup_timeout
            )

            httpx_output = f"{workspace_dir}/httpx_output.json"
            success, findings, output = self.execute_step(
                step_name=f"HTTP service verification ({len(http_urls)} URLs)",
                command=f"httpx -l {httpx_input} -json -silent -o {httpx_output} && cat {httpx_output}",
                timeout=httpx_timeout,
                parse_json=True,
            )

            web_services = [f.get("url") for f in findings if f.get("url")]

            steps["http_services"] = {
                "success": success,
                "web_services_found": len(web_services),
                "web_services": web_services,
            }
        else:
            steps["http_services"] = {
                "success": True,
                "web_services_found": 0,
                "web_services": [],
            }

        summary = {
            "total_hosts": len(all_hosts),
            "total_ports": steps["cidr_port_scan"]["ports_found"],
            "unique_ports": steps["cidr_port_scan"]["unique_ports"],
            "hosts": sorted(all_hosts)[:50],
            "web_services": steps["http_services"].get("web_services", [])[:20],
        }

        return self.create_result_dict(
            workflow_name="scan_cidr",
            target=cidrs,
            steps=steps,
            summary=summary,
        )
