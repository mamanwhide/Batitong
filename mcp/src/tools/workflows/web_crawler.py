"""
Web Crawler Workflow

Fast web crawling for URL and endpoint discovery.
Uses katana for crawling and optional waybackurls + gau for historical URLs.
"""

from typing import Dict, Any, List
from src.tools.workflows.base import BaseWorkflow


class WebCrawlerWorkflow(BaseWorkflow):
    """
    Fast web crawling for URL and endpoint discovery.

    Use cases:
    - URL discovery
    - API endpoint enumeration
    - Attack surface expansion
    """

    def crawl_website(
        self,
        urls: List[str],
        depth: int = 3,
        include_wayback: bool = True,
        timeout: int = 300,
    ) -> Dict[str, Any]:
        """
        Fast web crawling for URL and endpoint discovery.

        Workflow:
        1. Katana web crawling (240s)
        2. Optional: Waybackurls + gau historical URL discovery (60s), merged and deduped

        Args:
            urls: Starting URLs for crawling
            depth: Crawl depth (default: 3)
            include_wayback: Include Wayback Machine + gau archive URLs (default: True)
            timeout: Total timeout in seconds (default: 300s)

        Returns:
            Crawl results with discovered URLs and endpoints
        """
        steps = {}

        # ========================================
        # Calculate timeout distribution
        # ========================================
        setup_timeout = 10
        remaining_timeout = max(timeout - setup_timeout, 60)
        if include_wayback:
            katana_timeout = int(remaining_timeout * 0.75)  # 75% for crawling
            archive_timeout = remaining_timeout - katana_timeout  # 25% for archive sources
            wayback_timeout = int(archive_timeout * 0.6)
            gau_timeout = archive_timeout - wayback_timeout
        else:
            katana_timeout = remaining_timeout
            wayback_timeout = 0
            gau_timeout = 0

        # Create a safe workspace name from first URL
        first_url = urls[0] if urls else "unknown"
        safe_url = first_url.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
        workspace_dir = f"/opt/batitong/out/web_crawler_{safe_url}"

        # ========================================
        # STEP 0: Create workspace
        # ========================================
        self.execute_step(
            step_name="Create workspace",
            command=f"mkdir -p {workspace_dir}",
            timeout=setup_timeout,
            parse_json=False,
        )

        # Write starting URLs to file (escape single quotes)
        urls_file = f"{workspace_dir}/start_urls.txt"
        escaped_urls = [u.replace("'", "'\\''") for u in urls]
        self.docker_client.execute_command(
            f"echo '{chr(10).join(escaped_urls)}' > {urls_file}",
            timeout=setup_timeout
        )

        # ========================================
        # STEP 1: Katana web crawling
        # ========================================
        katana_output = f"{workspace_dir}/katana_output.json"
        success, findings, output = self.execute_step(
            step_name=f"Katana web crawling ({len(urls)} starting URLs, depth {depth})",
            command=f"katana -list {urls_file} -d {depth} -j -eof raw,body,timestamp,date,content_length,headers -silent -o {katana_output} && cat {katana_output}",
            timeout=katana_timeout,
            parse_json=True,
        )

        # Extract endpoints from katana findings
        discovered_urls = []
        endpoints = []

        for finding in findings:
            url = finding.get("url", "")
            if url:
                discovered_urls.append(url)

                # Extract path/endpoint
                try:
                    from urllib.parse import urlparse
                    parsed = urlparse(url)
                    if parsed.path and parsed.path != "/":
                        endpoints.append(parsed.path)
                except Exception:
                    pass

        steps["katana_crawl"] = {
            "success": success,
            "urls_discovered": len(discovered_urls),
            "endpoints": list(set(endpoints))[:50],  # Top 50 unique endpoints
            "findings": findings,
        }

        # ========================================
        # STEP 2: Optional Waybackurls
        # ========================================
        wayback_urls = []

        if include_wayback:
            # Extract domain from first URL
            try:
                from urllib.parse import urlparse
                parsed = urlparse(urls[0])
                domain = parsed.netloc
            except Exception:
                domain = urls[0].replace("https://", "").replace("http://", "").split("/")[0]

            wayback_output = f"{workspace_dir}/wayback_output.txt"
            # Escape domain for shell safety
            escaped_domain = domain.replace("'", "'\\''")
            success, findings, output = self.execute_step(
                step_name=f"Wayback URLs for {domain}",
                command=f"waybackurls '{escaped_domain}' > {wayback_output} && cat {wayback_output}",
                timeout=wayback_timeout,
                parse_json=False,
            )

            # Parse wayback URLs (one per line)
            wayback_urls = [line.strip() for line in output.strip().split("\n") if line.strip()]

            steps["wayback_urls"] = {
                "success": success,
                "historical_urls": len(wayback_urls),
                "urls": wayback_urls[:50],  # Top 50 to save tokens
            }

            # ========================================
            # STEP 2b: gau archive URLs (Wayback + OTX + CommonCrawl + URLScan)
            # ========================================
            gau_output = f"{workspace_dir}/gau_output.txt"
            gau_success, _, gau_text = self.execute_step(
                step_name=f"gau archive URLs for {domain}",
                command=f"gau --subs '{escaped_domain}' > {gau_output} && cat {gau_output}",
                timeout=gau_timeout,
                parse_json=False,
            )

            gau_urls = [line.strip() for line in gau_text.strip().split("\n") if line.strip()]

            steps["gau_urls"] = {
                "success": gau_success,
                "historical_urls": len(gau_urls),
            }

            # Merge + dedupe archive sources (different indexes, little overlap)
            wayback_urls = list(dict.fromkeys(wayback_urls + gau_urls))
            steps["wayback_urls"]["historical_urls"] = len(wayback_urls)
            steps["wayback_urls"]["urls"] = wayback_urls[:50]
        else:
            steps["wayback_urls"] = {
                "success": True,
                "historical_urls": 0,
                "urls": [],
            }
            steps["gau_urls"] = {
                "success": True,
                "historical_urls": 0,
            }

        # ========================================
        # SUMMARY
        # ========================================
        # Categorize endpoints
        api_endpoints = [ep for ep in endpoints if "/api" in ep.lower()]
        js_files = [ep for ep in endpoints if ep.endswith(".js")]
        interesting_paths = [ep for ep in endpoints if any(keyword in ep.lower() for keyword in ["/admin", "/api", "/backup", "/config", "/dashboard"])]

        total_urls = len(discovered_urls) + len(wayback_urls)
        unique_endpoints = list(set(endpoints))

        # Categorize the FULL URLs (crawl + archive) into the actionable attack surface
        # the reconFTW/Osmedeus chain extracts: JS bundles (secret/endpoint review),
        # API routes, parameterized URLs (injection surface), and auth/admin/sensitive paths.
        all_urls = list(dict.fromkeys(discovered_urls + wayback_urls))

        def _low(u: str) -> str:
            return u.lower()

        js_urls = [u for u in all_urls if _low(u).split("?")[0].endswith(".js")]
        api_urls = [u for u in all_urls if any(k in _low(u) for k in
                    ("/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/rest/", "/gql", "/.json"))]
        param_urls = [u for u in all_urls if "?" in u and "=" in u]
        auth_admin_urls = [u for u in all_urls if any(k in _low(u) for k in
                           ("/admin", "/login", "/signin", "/auth", "/sso", "/oauth", "/saml",
                            "/console", "/dashboard", "/internal", "/debug", "/.git", "/config",
                            "/backup", "/phpinfo", "/.env"))]

        # gf-style vulnerability-candidate triage (paraKang/reNgine fetch_url.gf_patterns +
        # web2-recon): bucket parameterized URLs by injectable param-name class so the scan
        # surfaces prioritized SQLi/XSS/SSRF/LFI/RCE/IDOR/redirect candidates for the AI /
        # hybrid stage to verify. Implemented as regex (gf is just a grep wrapper).
        import re as _re
        _GF_PATTERNS = {
            "sqli": r"[?&](?:id|select|report|category|order|sort|where|search|q|query|user|name|filter|row|table|from|sel|results|sleep|fetch|order_by)=",
            "xss": r"[?&](?:q|s|search|id|lang|keyword|query|page|name|redirect|url|return|view|message|cat|title|content|email|comment)=",
            "ssrf": r"[?&](?:url|uri|path|dest|redirect|continue|domain|callback|feed|host|site|target|proxy|next|out|to|image_url|imageurl|link|fetch|data|reference)=",
            "lfi": r"[?&](?:file|document|folder|path|pg|style|template|doc|page|name|cat|dir|download|include|read|view|content|load|prefix|detail)=",
            "rce": r"[?&](?:cmd|exec|command|execute|ping|query|jump|code|reg|do|func|arg|option|load|process|step|read|feature|exe|module|payload|run|print|system|shell)=",
            "idor": r"[?&](?:id|user|account|number|order|no|doc|key|email|group|profile|edit|report|uid|pid|gid|invoice|file_id|user_id|customer|member)=",
            "redirect": r"[?&](?:url|redirect|next|return|returnurl|goto|dest|destination|continue|redir|ret|u|link|out|to|image_url|go|checkout_url|callback)=",
        }
        gf_candidates = {}
        for _cls, _rx in _GF_PATTERNS.items():
            _hits = [u for u in param_urls if _re.search(_rx, _low(u))]
            if _hits:
                gf_candidates[_cls] = _hits[:30]

        summary = {
            "total_urls": total_urls,
            "api_endpoints": len(api_endpoints),
            "js_files": len(js_files),
            "interesting_paths": interesting_paths[:20],  # Top 20
            "unique_endpoints": unique_endpoints[:50],  # Top 50
            "js_urls": js_urls[:40],
            "api_urls": api_urls[:60],
            "param_urls": param_urls[:60],
            "auth_admin_urls": auth_admin_urls[:40],
            "gf_candidates": gf_candidates,
        }

        return self.create_result_dict(
            workflow_name="crawl_website",
            target=urls,
            steps=steps,
            summary=summary,
        )
