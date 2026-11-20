"""
Subdomain Discovery Workflow

Fast subdomain enumeration with live host verification.
Uses subfinder for passive enumeration, dnsx for DNS resolution filtering,
and httpx for live host probing.

Also exposes discover_subdomains_extensive() - a slower, broader-coverage
tier that merges subfinder + amass + tlsx-SAN passive sources, expands them
with alterx permutations, then resolves and live-probes the combined set.
"""

import re
from typing import Dict, Any
from src.tools.workflows.base import BaseWorkflow


# A dnsx-resolved line is a bare hostname. dnsx emits log lines ([WRN]/[INF]/[FTL]...)
# to stderr which get merged into the captured text - they must never be treated as
# resolved hosts (writing one as the httpx input corrupts the whole live-probe step).
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$"
)


def _clean_resolved(text: str) -> "list[str]":
    """Keep only valid bare hostnames from dnsx output, dropping log-line noise."""
    return [
        h for h in (line.strip() for line in (text or "").splitlines())
        if h and " " not in h and _HOSTNAME_RE.match(h)
    ]


class SubdomainDiscoveryWorkflow(BaseWorkflow):
    """
    Fast subdomain discovery and live host verification.

    Use cases:
    - Initial reconnaissance
    - Attack surface mapping
    - Target expansion
    """

    def discover_subdomains(
        self,
        domain: str,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Discover subdomains and verify live hosts.

        Workflow:
        1. Subfinder passive enumeration (180s)
        2. dnsx DNS resolution filtering (drops non-resolving subdomains)
        3. httpx live host probing (120s)

        Args:
            domain: Target domain (e.g., "example.com")
            timeout: Total timeout in seconds (default: 300s)

        Returns:
            Subdomain enumeration results with live hosts
        """
        steps = {}

        # ========================================
        # Calculate timeout distribution
        # ========================================
        setup_timeout = 10
        remaining_timeout = max(timeout - setup_timeout, 60)
        subfinder_timeout = int(remaining_timeout * 0.5)  # 50% for subdomain enum
        dnsx_timeout = int(remaining_timeout * 0.15)  # 15% for DNS resolution filtering
        httpx_timeout = remaining_timeout - subfinder_timeout - dnsx_timeout  # remainder for live probing

        # Sanitize domain for workspace name
        safe_domain = domain.replace("'", "").replace(";", "").replace("&", "")
        workspace_dir = f"/opt/batitong/out/subdomain_discovery_{safe_domain}"

        # ========================================
        # STEP 0: Create workspace
        # ========================================
        self.execute_step(
            step_name="Create workspace",
            command=f"mkdir -p {workspace_dir}",
            timeout=setup_timeout,
            parse_json=False,
        )

        # ========================================
        # STEP 1: Subfinder enumeration
        # ========================================
        # Escape domain for shell safety
        escaped_domain = domain.replace("'", "'\\''")
        subfinder_output = f"{workspace_dir}/subdomains.txt"
        success, findings, output = self.execute_step(
            step_name=f"Subdomain enumeration for {domain}",
            command=f"subfinder -d '{escaped_domain}' -silent -o {subfinder_output} && cat {subfinder_output}",
            timeout=subfinder_timeout,
            parse_json=False,
        )

        # Parse subdomains (one per line)
        subdomains = [line.strip() for line in output.strip().split("\n") if line.strip()]

        steps["subdomain_enum"] = {
            "success": success,
            "subdomains_found": len(subdomains),
            "unique_domains": subdomains,
        }

        # ========================================
        # STEP 1.5: dnsx resolution filtering
        # ========================================
        # Drop subdomains that don't resolve so httpx isn't wasted on dead hosts
        resolved_subdomains = subdomains

        if subdomains:
            dnsx_output = f"{workspace_dir}/dnsx_output.txt"
            dnsx_success, _, dnsx_text = self.execute_step(
                step_name=f"DNS resolution filtering ({len(subdomains)} candidates)",
                command=f"dnsx -l {subfinder_output} -silent -o {dnsx_output} && cat {dnsx_output}",
                timeout=dnsx_timeout,
                parse_json=False,
            )

            if dnsx_success:
                _resolved = _clean_resolved(dnsx_text)
                if _resolved:
                    resolved_subdomains = _resolved

            steps["dns_resolution"] = {
                "success": dnsx_success,
                "resolved_count": len(resolved_subdomains),
                "dropped_count": max(len(subdomains) - len(resolved_subdomains), 0),
            }
        else:
            steps["dns_resolution"] = {
                "success": False,
                "resolved_count": 0,
                "dropped_count": 0,
            }

        # ========================================
        # STEP 2: httpx live probing
        # ========================================
        live_urls = []

        if resolved_subdomains:
            # Write resolved subdomains to file for httpx (already discovered, safe)
            httpx_input = f"{workspace_dir}/httpx_input.txt"
            self.docker_client.execute_command(
                f"echo '{chr(10).join(resolved_subdomains)}' > {httpx_input}",
                timeout=setup_timeout
            )

            httpx_output = f"{workspace_dir}/httpx_output.json"
            success, findings, output = self.execute_step(
                step_name=f"Live host probing ({len(resolved_subdomains)} targets)",
                command=f"httpx -l {httpx_input} -mc 200,201,301,302,303,307,308,401,403 -json -silent -o {httpx_output} && cat {httpx_output}",
                timeout=httpx_timeout,
                parse_json=True,
            )

            # Analyze results
            live_hosts = len(findings)
            by_status = {}

            for finding in findings:
                status = finding.get("status_code", "unknown")
                by_status[str(status)] = by_status.get(str(status), 0) + 1

                url = finding.get("url", "")
                if url:
                    live_urls.append(url)

            steps["live_probe"] = {
                "success": success,
                "live_hosts": live_hosts,
                "by_status": by_status,
                "findings": findings,
            }
        else:
            steps["live_probe"] = {
                "success": False,
                "live_hosts": 0,
                "error": "No subdomains found to probe",
            }

        # ========================================
        # SUMMARY
        # ========================================
        summary = {
            "total_subdomains": len(subdomains),
            "resolved_subdomains": len(resolved_subdomains),
            "live_hosts": steps["live_probe"].get("live_hosts", 0),
            "live_urls": live_urls[:20],  # Top 20 to save tokens
            "subdomain_list": subdomains[:50],  # Top 50 to save tokens
        }

        return self.create_result_dict(
            workflow_name="discover_subdomains",
            target=domain,
            steps=steps,
            summary=summary,
        )

    def discover_subdomains_extensive(
        self,
        domain: str,
        timeout: int = 900,
    ) -> Dict[str, Any]:
        """
        Thorough subdomain discovery: merges two independent passive sources,
        expands coverage with permutation generation, then resolves and
        live-probes the combined candidate set. Use when discover_subdomains()
        isn't finding enough and you can afford a longer scan.

        Workflow:
        1. Subfinder + Amass + tlsx-SAN passive enumeration, merged + deduped (40% of timeout)
        2. Alterx permutation generation from the merged seed list (10%)
        3. dnsx resolution of merged + permuted candidates (25%)
        4. httpx live host probing (25%)

        Args:
            domain: Target domain (e.g., "example.com")
            timeout: Total timeout in seconds (default: 900s - this is the
                thorough tier; budget more time than discover_subdomains())

        Returns:
            Subdomain enumeration results with broader coverage than
            discover_subdomains(), at the cost of more time.
        """
        steps = {}

        setup_timeout = 10
        remaining_timeout = max(timeout - setup_timeout, 120)
        passive_timeout = int(remaining_timeout * 0.4)
        alterx_timeout = int(remaining_timeout * 0.1)
        dnsx_timeout = int(remaining_timeout * 0.25)
        httpx_timeout = remaining_timeout - passive_timeout - alterx_timeout - dnsx_timeout

        safe_domain = domain.replace("'", "").replace(";", "").replace("&", "").replace("/", "_")
        workspace_dir = f"/opt/batitong/out/subdomain_extensive_{safe_domain}"

        self.execute_step(
            step_name="Create workspace",
            command=f"mkdir -p {workspace_dir}",
            timeout=setup_timeout,
            parse_json=False,
        )

        escaped_domain = domain.replace("'", "'\\''")

        # ========================================
        # STEP 1: Subfinder + Amass + tlsx-SAN passive enumeration (merged)
        # ========================================
        subfinder_timeout = int(passive_timeout * 0.45)
        amass_timeout = int(passive_timeout * 0.35)
        tlsx_timeout = passive_timeout - subfinder_timeout - amass_timeout

        subfinder_output = f"{workspace_dir}/subfinder.txt"
        success_sf, _, out_sf = self.execute_step(
            step_name=f"Subfinder passive enumeration for {domain}",
            command=f"subfinder -d '{escaped_domain}' -silent -o {subfinder_output} && cat {subfinder_output}",
            timeout=subfinder_timeout,
            parse_json=False,
        )
        subfinder_subs = [l.strip() for l in out_sf.strip().split("\n") if l.strip()]

        amass_output = f"{workspace_dir}/amass.txt"
        success_am, _, out_am = self.execute_step(
            step_name=f"Amass passive enumeration for {domain}",
            command=f"amass enum -passive -d '{escaped_domain}' -o {amass_output} && cat {amass_output}",
            timeout=amass_timeout,
            parse_json=False,
        )
        amass_subs = [l.strip() for l in out_am.strip().split("\n") if l.strip()]

        # tlsx pulls the apex cert's SAN list - a quick way to catch sibling
        # subdomains that share a wildcard/SAN certificate but never appear
        # in passive-source indexes.
        tlsx_output = f"{workspace_dir}/tlsx.txt"
        success_tx, _, out_tx = self.execute_step(
            step_name=f"tlsx certificate SAN extraction for {domain}",
            command=f"tlsx -host '{escaped_domain}' -san -cn -silent -resp-only -o {tlsx_output} && cat {tlsx_output}",
            timeout=tlsx_timeout,
            parse_json=False,
        )
        tlsx_subs = [l.strip().lstrip("*.") for l in out_tx.strip().split("\n") if l.strip()]

        merged_subs = sorted(set(subfinder_subs) | set(amass_subs) | set(tlsx_subs))

        steps["passive_enum"] = {
            "subfinder_success": success_sf,
            "amass_success": success_am,
            "tlsx_success": success_tx,
            "subfinder_count": len(subfinder_subs),
            "amass_count": len(amass_subs),
            "tlsx_count": len(tlsx_subs),
            "merged_count": len(merged_subs),
        }

        merged_file = f"{workspace_dir}/merged.txt"
        if merged_subs:
            self.docker_client.execute_command(
                f"echo '{chr(10).join(merged_subs)}' > {merged_file}",
                timeout=setup_timeout
            )

        # ========================================
        # STEP 2: Alterx permutation generation from the merged seed list
        # ========================================
        permuted_subs: list = []
        if merged_subs:
            alterx_output = f"{workspace_dir}/alterx.txt"
            alterx_success, _, out_ax = self.execute_step(
                step_name=f"Alterx permutation generation ({len(merged_subs)} seeds)",
                command=f"alterx -l {merged_file} -silent -o {alterx_output} && cat {alterx_output}",
                timeout=alterx_timeout,
                parse_json=False,
            )
            permuted_subs = [l.strip() for l in out_ax.strip().split("\n") if l.strip()]
            steps["alterx_permutation"] = {
                "success": alterx_success,
                "candidates_generated": len(permuted_subs),
            }
        else:
            steps["alterx_permutation"] = {"success": False, "candidates_generated": 0}

        # ========================================
        # STEP 3: dnsx resolution of merged + permuted candidates
        # ========================================
        all_candidates = sorted(set(merged_subs) | set(permuted_subs))
        resolved_subdomains = all_candidates

        if all_candidates:
            candidates_file = f"{workspace_dir}/candidates.txt"
            self.docker_client.execute_command(
                f"echo '{chr(10).join(all_candidates)}' > {candidates_file}",
                timeout=setup_timeout
            )

            dnsx_output = f"{workspace_dir}/dnsx_output.txt"
            dnsx_success, _, dnsx_text = self.execute_step(
                step_name=f"DNS resolution filtering ({len(all_candidates)} candidates)",
                command=f"dnsx -l {candidates_file} -silent -o {dnsx_output} && cat {dnsx_output}",
                timeout=dnsx_timeout,
                parse_json=False,
            )
            if dnsx_success:
                _resolved = _clean_resolved(dnsx_text)
                if _resolved:
                    resolved_subdomains = _resolved
            steps["dns_resolution"] = {
                "success": dnsx_success,
                "resolved_count": len(resolved_subdomains),
                "dropped_count": max(len(all_candidates) - len(resolved_subdomains), 0),
            }
        else:
            steps["dns_resolution"] = {"success": False, "resolved_count": 0, "dropped_count": 0}

        # ========================================
        # STEP 4: httpx live host probing
        # ========================================
        live_urls = []
        if resolved_subdomains:
            httpx_input = f"{workspace_dir}/httpx_input.txt"
            self.docker_client.execute_command(
                f"echo '{chr(10).join(resolved_subdomains)}' > {httpx_input}",
                timeout=setup_timeout
            )

            httpx_output = f"{workspace_dir}/httpx_output.json"
            success, findings, output = self.execute_step(
                step_name=f"Live host probing ({len(resolved_subdomains)} targets)",
                command=f"httpx -l {httpx_input} -mc 200,201,301,302,303,307,308,401,403 -json -silent -o {httpx_output} && cat {httpx_output}",
                timeout=httpx_timeout,
                parse_json=True,
            )

            by_status = {}
            for finding in findings:
                status = finding.get("status_code", "unknown")
                by_status[str(status)] = by_status.get(str(status), 0) + 1
                url = finding.get("url", "")
                if url:
                    live_urls.append(url)

            steps["live_probe"] = {
                "success": success,
                "live_hosts": len(findings),
                "by_status": by_status,
                "findings": findings,
            }
        else:
            steps["live_probe"] = {
                "success": False,
                "live_hosts": 0,
                "error": "No subdomains found to probe",
            }

        # ========================================
        # SUMMARY
        # ========================================
        summary = {
            "total_candidates": len(all_candidates),
            "resolved_subdomains": len(resolved_subdomains),
            "live_hosts": steps["live_probe"].get("live_hosts", 0),
            "live_urls": live_urls[:20],
            "subdomain_list": resolved_subdomains[:50],
        }

        return self.create_result_dict(
            workflow_name="discover_subdomains_extensive",
            target=domain,
            steps=steps,
            summary=summary,
        )
