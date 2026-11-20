"""
API Recon Workflow (API-surface discovery, OWASP API Security Top 10 focus)

Discovers an API's attack surface deterministically (no AI): locates OpenAPI/
Swagger specifications and GraphQL endpoints, inventories the declared paths, and
flags exposed documentation/introspection. Grounded in the OWASP API Security
Top 10 (API9 Improper Inventory Management, API8 Security Misconfiguration, API7
SSRF/exposed internals). Endpoint EXPLOITATION (BOLA/BFLA/auth) is the AI/hybrid
stage's job — this layer builds the verified inventory it works from.
"""

import json
import shlex
from typing import Any, Dict, List

from src.tools.workflows.base import BaseWorkflow


# Common OpenAPI/Swagger spec + API-doc + GraphQL paths probed on the target base.
_SPEC_PATHS = [
    "/swagger.json", "/swagger/v1/swagger.json", "/swagger/v2/swagger.json",
    "/v2/swagger.json", "/v3/swagger.json", "/openapi.json", "/openapi.yaml",
    "/v2/api-docs", "/v3/api-docs", "/api-docs", "/api/swagger.json",
    "/api/openapi.json", "/api/v1/openapi.json", "/api/v1/swagger.json",
    "/api/v2/openapi.json", "/api/v2/swagger.json", "/swagger/docs/v1",
    "/swagger/docs/v2", "/api/swagger/swagger.json",
    "/swagger-ui.html", "/swagger-ui/index.html", "/swagger/index.html",
    "/swagger-resources", "/redoc", "/docs", "/api/docs", "/api/swagger-ui.html",
    "/.well-known/openapi.json", "/actuator", "/actuator/mappings",
    "/graphql", "/api/graphql", "/graphiql", "/v1/graphql",
    "/api", "/api/v1", "/api/v2", "/rest", "/wsdl",
]

# OpenAPI/Swagger JSON specs we can parse endpoints out of with jq.
_OPENAPI_HINTS = ("swagger.json", "openapi.json", "api-docs", "/v2/api-docs",
                  "/v3/api-docs", "openapi.yaml")
# A path that, if live, means interactive API docs are exposed (API8/API9).
_DOC_HINTS = ("swagger-ui", "redoc", "graphiql", "/docs", "swagger-resources")


class ApiReconWorkflow(BaseWorkflow):
    """Deterministic API attack-surface discovery (specs, endpoints, GraphQL)."""

    def discover_api_surface(
        self,
        target: str,
        timeout: int = 240,
    ) -> Dict[str, Any]:
        """
        Probe for API specs / docs / GraphQL and inventory declared endpoints.

        Args:
            target: Base URL or host (e.g. "https://api.example.com").
            timeout: Total timeout in seconds.

        Returns:
            Standard result dict. `findings` carries one entry per discovered spec /
            exposed doc / GraphQL endpoint, plus the extracted path inventory.
        """
        steps: Dict[str, Any] = {}
        base = target.strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            base = "https://" + base

        setup_timeout = 10
        probe_timeout = max(int((timeout - setup_timeout) * 0.5), 30)
        parse_timeout = max(timeout - setup_timeout - probe_timeout, 20)
        safe = base.replace("https://", "").replace("http://", "").replace("/", "_").replace(":", "_")
        workspace_dir = f"/opt/batitong/out/api_recon_{safe}"
        self.execute_step("Create workspace", f"mkdir -p {workspace_dir}",
                          timeout=setup_timeout, parse_json=False)

        # 1) Probe all candidate spec/doc/GraphQL paths with httpx (match live codes).
        urls = [base + p for p in _SPEC_PATHS]
        url_file = f"{workspace_dir}/urls.txt"
        self.docker_client.execute_command(
            f"echo '{chr(10).join(urls)}' > {url_file}", timeout=setup_timeout)
        httpx_out = f"{workspace_dir}/httpx.json"
        success, findings, _ = self.execute_step(
            step_name=f"Probe {len(urls)} API/spec paths",
            command=(f"httpx -l {url_file} -mc 200,201,401,403 -json -silent "
                     f"-o {httpx_out} && cat {httpx_out}"),
            timeout=probe_timeout, parse_json=True,
        )

        live: List[Dict[str, Any]] = []
        for f in findings:
            u = f.get("url") or ""
            if not u:
                continue
            ctype = str(f.get("content_type") or f.get("content-type") or "").lower()
            live.append({"url": u, "status": f.get("status_code") or f.get("status-code"),
                         "content_type": ctype})
        steps["probe"] = {"success": success, "live_paths": len(live), "findings": findings}

        # 2) Classify + extract endpoints from any OpenAPI/Swagger JSON spec (jq).
        specs: List[str] = []
        docs: List[str] = []
        graphql: List[str] = []
        endpoints: List[str] = []
        for item in live:
            u = item["url"]
            low = u.lower()
            if "graphql" in low:
                graphql.append(u)
            elif any(h in low for h in _OPENAPI_HINTS) or "json" in item.get("content_type", ""):
                specs.append(u)
            elif any(h in low for h in _DOC_HINTS):
                docs.append(u)

        endpoint_methods: Dict[str, List[str]] = {}
        for spec in specs[:6]:
            spec_q = shlex.quote(spec)
            # OpenAPI 2/3: emit one "<path> <METHOD>" line per declared verb so the
            # inventory carries the HTTP method(s) each endpoint accepts (BOLA/BFLA
            # testing needs the verb). -M = monochrome (jq ANSI codes break parsing).
            jqf = ('.paths | to_entries[] | .key as $p | (.value | keys[]) as $m | '
                   'select($m|ascii_downcase|test('
                   '"^(get|post|put|delete|patch|head|options|trace)$")) | '
                   '"\\($p) \\($m|ascii_upcase)"')
            _, _, out = self.execute_step(
                step_name=f"Extract endpoints+methods from {spec}",
                command=(f"curl -sk --max-time 20 {spec_q} | "
                         f"jq -rM '{jqf}' 2>/dev/null | head -400"),
                timeout=30, parse_json=False, print_progress=False,
            )
            for line in (out or "").splitlines():
                parts = line.strip().split()
                if parts and parts[0].startswith("/"):
                    p = parts[0]
                    endpoint_methods.setdefault(p, [])
                    if len(parts) >= 2:
                        m = parts[1].upper()
                        if m not in endpoint_methods[p]:
                            endpoint_methods[p].append(m)
        endpoints = list(endpoint_methods.keys())

        # 3) GraphQL introspection probe (API8/API9 — introspection enabled in prod).
        graphql_introspection = []
        for gq in graphql[:3]:
            gq_q = shlex.quote(gq)
            _, _, out = self.execute_step(
                step_name=f"GraphQL introspection probe {gq}",
                command=(f"curl -sk --max-time 15 -X POST {gq_q} "
                         f"-H 'Content-Type: application/json' "
                         f"""-d '{{"query":"{{__schema{{types{{name}}}}}}"}}' | head -c 3000"""),
                timeout=20, parse_json=False, print_progress=False,
            )
            text = (out or "").strip()
            introspected = False
            try:
                _j = json.loads(text)
                introspected = isinstance(_j, dict) and isinstance(
                    ((_j.get("data") or {}).get("__schema") or {}).get("types"), list)
            except Exception:
                # head -c truncates valid JSON; require BOTH markers (quoted) to avoid
                # matching an HTML error page that merely mentions the word "types".
                introspected = '"__schema"' in text and '"types"' in text
            if introspected:
                graphql_introspection.append(gq)

        steps["inventory"] = {
            "specs": specs, "docs": docs, "graphql": graphql,
            "graphql_introspection": graphql_introspection,
            "endpoints_found": len(endpoints), "endpoints": endpoints[:200],
            "endpoint_methods": {p: endpoint_methods[p] for p in endpoints[:200]},
        }

        summary = {
            "live_paths": len(live),
            "specs_found": len(specs),
            "docs_exposed": len(docs),
            "graphql_endpoints": len(graphql),
            "graphql_introspection": len(graphql_introspection),
            "endpoints_found": len(endpoints),
            "sample_endpoints": endpoints[:25],
            "endpoint_methods": {p: endpoint_methods[p] for p in endpoints[:60]},
            "write_methods": sorted({m for ms in endpoint_methods.values() for m in ms
                                     if m in ("POST", "PUT", "DELETE", "PATCH")}),
            "sample_with_methods": [f"{p} [{','.join(endpoint_methods[p])}]"
                                    for p in endpoints[:25] if endpoint_methods.get(p)],
        }
        return self.create_result_dict("discover_api_surface", target, steps, summary)
