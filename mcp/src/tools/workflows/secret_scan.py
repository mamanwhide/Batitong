"""
Secret Scan Workflow

Clones a git repository and scans its full commit history for leaked
secrets (API keys, tokens, credentials) using gitleaks.
"""

from typing import Dict, Any
from src.tools.workflows.base import BaseWorkflow


class SecretScanWorkflow(BaseWorkflow):
    """
    Clone a repo and scan its commit history for leaked secrets.

    Use cases:
    - Supply-chain / source-leak recon (feeds the OSINT secret_leak entity type)
    - Verifying whether a discovered public repo actually leaks credentials
    """

    def scan_repo(
        self,
        repo_url: str,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Clone a repo and scan its full history for secrets with gitleaks.

        Workflow:
        1. Full clone, not shallow - secrets often live in old commits (70% of timeout)
        2. gitleaks detect over the full history (30% of timeout)

        Args:
            repo_url: HTTPS git URL (e.g. "https://github.com/org/repo.git")
            timeout: Total timeout in seconds (default: 300s)

        Returns:
            Secret scan results with rule breakdown and leaked file paths
        """
        steps = {}

        safe_repo = repo_url.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
        workspace_dir = f"/opt/batitong/out/secret_scan_{safe_repo}"
        repo_dir = f"{workspace_dir}/repo"

        setup_timeout = 10
        remaining_timeout = max(timeout - setup_timeout, 60)
        clone_timeout = int(remaining_timeout * 0.7)
        scan_timeout = remaining_timeout - clone_timeout

        self.execute_step(
            step_name="Create workspace",
            command=f"mkdir -p {workspace_dir}",
            timeout=setup_timeout,
            parse_json=False,
        )

        escaped_url = repo_url.replace("'", "'\\''")
        success, _, output = self.execute_step(
            step_name=f"Cloning repository {repo_url}",
            command=f"rm -rf {repo_dir} && git clone --quiet '{escaped_url}' {repo_dir}",
            timeout=clone_timeout,
            parse_json=False,
        )

        steps["clone"] = {"success": success}

        findings = []

        if success:
            gitleaks_output = f"{workspace_dir}/gitleaks_output.json"
            scan_success, findings, output = self.execute_step(
                step_name="gitleaks secret scan (full history)",
                command=f"gitleaks detect --source {repo_dir} --report-format json --report-path {gitleaks_output} --exit-code 0 > /dev/null 2>&1; test -f {gitleaks_output} && cat {gitleaks_output} || echo '[]'",
                timeout=scan_timeout,
                parse_json=True,
            )

            steps["gitleaks_scan"] = {
                "success": scan_success,
                "secrets_found": len(findings),
                "findings": findings,
            }
        else:
            steps["gitleaks_scan"] = {
                "success": False,
                "secrets_found": 0,
                "error": "Clone failed, scan skipped",
            }

        by_rule: Dict[str, int] = {}
        leaked_files = set()

        for finding in findings:
            rule = finding.get("RuleID", "unknown")
            by_rule[rule] = by_rule.get(rule, 0) + 1

            file_path = finding.get("File")
            if file_path:
                leaked_files.add(file_path)

        summary = {
            "total_secrets": len(findings),
            "by_rule": by_rule,
            "leaked_files": sorted(leaked_files)[:20],
        }

        return self.create_result_dict(
            workflow_name="scan_repo",
            target=repo_url,
            steps=steps,
            summary=summary,
        )
