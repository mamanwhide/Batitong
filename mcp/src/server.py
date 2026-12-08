#!/usr/bin/env python3
"""
Batitong MCP Server
A Model Context Protocol server for the Batitong security toolbox.

Architecture:
- Health & Diagnostics (3 tools)
- Generic Executor (2 tools)
- Workflow Discovery & Execution (2 tools)
"""

import os
import uuid
from typing import Optional, Dict, Any, List
from fastmcp import FastMCP

from src.docker_client import BatitongDockerClient
from src.tools.core.executor import GenericExecutor
from src.tools.core.health import HealthChecker
from src.tools.workflows.list_workflows import WorkflowRegistry
from src.tools.mobile.analyzer import MobileAnalyzer
from src.redaction_middleware import DetokenizeMiddleware


# Initialize FastMCP server
mcp = FastMCP("Batitong CyberSecurity")
# Provider-bound payloads are tokenized by the egress redactor; restore raw
# values at the tool boundary so execution keeps full capability.
mcp.add_middleware(DetokenizeMiddleware())

# Initialize Docker client
docker_client = BatitongDockerClient(
    container_name=os.getenv("DOCKER_CONTAINER_NAME", "batitong"),
    timeout=int(os.getenv("DOCKER_TIMEOUT", "300")),
)

# Initialize core components
executor = GenericExecutor(docker_client)
health_checker = HealthChecker(docker_client)

# Initialize workflow registry for dynamic discovery
workflow_registry = WorkflowRegistry(docker_client)

# Mobile Offsec analyzer — native adb/frida/jadx/apktool ops in the toolbox
mobile = MobileAnalyzer(executor)


# ============================================================================
# HEALTH & DIAGNOSTICS (3 tools)
# ============================================================================

# ============================================================
# SESSION MANAGEMENT
# ============================================================

# Generate a unique session ID when the MCP server starts
SESSION_ID = uuid.uuid4().hex[:8]


@mcp.tool()
def get_session() -> Dict[str, str]:
    """
    Return the current MCP session ID.

    This ID is generated automatically when the server starts.
    It stays the same for the entire lifetime of the server.
    """
    return {
        "session_id": SESSION_ID
    }

@mcp.tool()
def health_check() -> Dict[str, Any]:
    """
    Perform a comprehensive health check of the Batitong toolbox.

    Checks:
    - Container running status
    - Essential tools availability (naabu, nuclei, httpx, subfinder)
    - Disk usage
    - Overall system health

    Returns:
        Health status with detailed diagnostics.

    Example:
        {
          "healthy": true,
          "container_running": true,
          "tools_available": {"naabu": true, "nuclei": true, ...},
          "disk_usage": {...},
          "message": "All systems operational"
        }
    """
    health_status = health_checker.check()
    return health_status.model_dump()


@mcp.tool()
def check_tool(tool_name: str) -> Dict[str, Any]:
    """
    Check if a specific security tool is available and get its version.

    Args:
        tool_name: Name of the tool to check (e.g., "naabu", "nuclei", "httpx")

    Returns:
        Tool availability status and version information.

    Example:
        check_tool("naabu")
        → {"tool_name": "naabu", "available": true, "version": "v2.3.7"}
    """
    return health_checker.check_tool(tool_name)


@mcp.tool()
def diagnose() -> Dict[str, Any]:
    """
    Run comprehensive diagnostics on the Batitong toolbox.

    Performs:
    - Full health check
    - Network connectivity tests (DNS, internet, HTTPS)
    - Resource usage analysis (disk, memory, processes)
    - Essential tools verification

    Returns:
        Complete diagnostic report.

    Use this when troubleshooting issues or before starting a pentest campaign.
    """
    return health_checker.diagnose()


@mcp.tool()
def offsec_toolcheck() -> Dict[str, Any]:
    """
    Preflight the offensive-security toolchain: report, PER SKILL / category, which
    referenced CLI tools are INSTALLED in the batitong toolbox vs MISSING, plus how
    to ENABLE the missing ones. Run this BEFORE applying an offsec skill (binary-
    exploitation, reverse-engineering, password-cracking, firmware-iot, container-
    escape, wireless-attacks, phishing-initial-access, network-services, mobile) so
    you only invoke tools that actually exist — and surface a clear, actionable gap
    instead of failing mid-attack.

    Returns per-category {installed, missing, enable, ready} plus a summary. Tools
    tagged EXTERNAL/HARDWARE or EXTERNAL/INFRA run outside the toolbox by design.
    """
    catalog = {
        "network-services": {
            "enable": "apt: nmap  (naabu/masscan/httpx/nuclei already in image)",
            "tools": ["nmap", "naabu", "masscan", "httpx", "nuclei", "ffuf"],
        },
        "binary-exploitation": {
            "enable": "apt: gdb file binutils nasm patchelf | pip: pwntools ropgadget ropper | gem: one_gadget",
            "tools": ["file", "gdb", "checksec", "ROPgadget", "ropper", "one_gadget",
                      "patchelf", "nasm", "pwn", "nm", "objdump", "readelf"],
        },
        "reverse-engineering": {
            "enable": "apt: radare2 binwalk foremost upx-ucl yara ltrace strace file | pip: capa | ghidra: manual",
            "tools": ["radare2", "r2", "rabin2", "ltrace", "strace", "binwalk",
                      "foremost", "upx", "yara", "capa", "gdb", "file", "ghidra"],
        },
        "password-cracking": {
            "enable": "apt: john hashcat | pip: hashid name-that-hash | *2john ship with john",
            "tools": ["hashcat", "john", "hashid", "name-that-hash", "zip2john",
                      "keepass2john", "hcxpcapngtool"],
        },
        "firmware-iot": {
            "enable": "apt: binwalk qemu-user-static flashrom openocd | pip: unblob jefferson ubi_reader | sasquatch: manual",
            "tools": ["binwalk", "unblob", "sasquatch", "jefferson", "flashrom",
                      "openocd", "qemu-mipsel-static", "qemu-arm-static"],
        },
        "container-escape": {
            "enable": "apt: docker.io util-linux (nsenter/capsh) | amicontained/deepce/cdk: manual download",
            "tools": ["docker", "nsenter", "capsh", "unshare", "amicontained", "deepce", "cdk"],
        },
        "mobile-android-offsec": {
            "enable": "baked into the batitong image (rebuild batitong if missing)",
            "tools": ["adb", "frida", "jadx", "apktool", "objection", "mitmdump"],
        },
        "wireless-attacks": {
            "enable": "EXTERNAL/HARDWARE — needs a monitor-mode adapter on the HOST; capture there, crack captures here",
            "tools": ["aircrack-ng", "airmon-ng", "hcxdumptool", "reaver", "bettercap", "bluetoothctl"],
        },
        "phishing-initial-access": {
            "enable": "EXTERNAL/INFRA — gophish/evilginx2/modlishka run on dedicated red-team infra, not the toolbox",
            "tools": ["gophish", "evilginx2", "modlishka", "cewl"],
        },
    }

    all_tools = sorted({t for c in catalog.values() for t in c["tools"]})
    script = (
        'for t in ' + " ".join(all_tools) + '; do '
        'if command -v "$t" >/dev/null 2>&1; then echo "OK $t"; else echo "MISS $t"; fi; '
        'done'
    )
    out = executor.execute_script(script, script_name="offsec_toolcheck.sh", timeout=60)
    installed = {
        line[3:].strip()
        for line in (out.raw_output or "").splitlines()
        if line.strip().startswith("OK ")
    }

    categories: Dict[str, Any] = {}
    total_ok = total = 0
    for cat, meta in catalog.items():
        ok = [t for t in meta["tools"] if t in installed]
        miss = [t for t in meta["tools"] if t not in installed]
        total_ok += len(ok)
        total += len(meta["tools"])
        categories[cat] = {
            "installed": ok,
            "missing": miss,
            "enable": meta["enable"],
            "ready": not miss,
        }
    return {
        "summary": f"{total_ok}/{total} skill tools present in the toolbox",
        "note": (
            "Add missing in-container tools via the container package manager or a "
            "batitong image rebuild. HARDWARE/INFRA categories run outside the toolbox by design."
        ),
        "categories": categories,
    }


# ============================================================================
# GENERIC EXECUTOR (2 tools)
# ============================================================================

@mcp.tool()
def execute_command(
    command: str,
    timeout: Optional[int] = 300,
    workdir: Optional[str] = None,
    session_id: Optional[str] = None,  # NEW
) -> str:
    """
    Execute any whitelisted security tool command in the Batitong toolbox.

    This is the most flexible tool - use it to run any security tool that's not
    covered by the specialized workflows.

    Security:
    - Only whitelisted tools are allowed (30+ tools available)
    - Dangerous patterns are blocked (rm -rf, fork bombs, etc.)
    - All commands run in isolated Docker container
    - Configurable timeouts

    Args:
        command: Command to execute (e.g., "httpx -u https://example.com -json")
        timeout: Timeout in seconds (default: 300)
        workdir: Working directory for execution (optional)

    Returns:
        Execution results with stdout, stderr, exit code, and duration.

    Examples:
        # HTTP probing
        execute_command("httpx -u https://example.com -json")

        # Subdomain enumeration
        execute_command("subfinder -d example.com -silent")

        # Web fuzzing
        execute_command("ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt")

        # DNS enumeration
        execute_command("dig example.com ANY")

    Note: Use list_allowed_tools() to see all available tools.
    """

    result = executor.execute(
        command=command,
        timeout=timeout,
        workdir=workdir,
        session_id=session_id,   # pass through
    )

    exit_code = result.execution_result.exit_code
    duration = result.execution_result.duration
    stdout = result.raw_output or ""
    stderr = result.execution_result.stderr or ""

    output = []
    output.append("=" * 60)
    output.append(f"COMMAND  : {command}")
    output.append(f"EXIT CODE: {exit_code}")
    output.append(f"DURATION : {duration:.2f}s")
    output.append("=" * 60)
    output.append("")

    if stdout:
        output.append("STDOUT:")
        output.append(stdout.strip())
        output.append("")

    if stderr:
        output.append("STDERR:")
        output.append(stderr.strip())
        output.append("")

    if not stdout and not stderr:
        output.append("[NO OUTPUT]")

    return "\n".join(output)

@mcp.tool()
def list_allowed_tools() -> Dict[str, Any]:
    """
    List all security tools available via execute_command.

    Returns a complete list of whitelisted tools that can be executed safely.

    Categories:
    - Port scanners: naabu, masscan
    - Web tools: httpx, nuclei, ffuf, dirb, wafw00f, sqlmap, arjun, finalrecon, lightpanda, cmseek, wpscan
    - Recon: subfinder, waybackurls, katana
    - DNS: dig, nslookup
    - Network: curl, wget, ping
    - AD/Windows: netexec, bloodhound-python, impacket-smbclient
    - Kubernetes: kubectl, kubeletctl, kubescape
    - Misc: jq, grep, awk, sed

    Returns:
        List of allowed tools with count.
    """
    tools = executor.list_allowed_tools()
    return {
        "allowed_tools": tools,
        "count": len(tools),
        "categories": {
            "port_scanners": ["naabu", "masscan"],
            "web": ["httpx", "nuclei", "ffuf", "dirb", "wafw00f", "sqlmap", "arjun", "finalrecon", "lightpanda", "vulnx", "hydra","whatweb","cmseek","wpscan"],
            "recon": ["subfinder", "waybackurls", "katana"],
            "dns": ["dig", "nslookup"],
            "network": ["curl", "wget", "ping"],
            "ad_windows": ["netexec", "bloodhound-python", "smbclient.py", "hashcat", "Get-GPPPassword.py", "GetADComputer.py", "GetADUsers.py", "GetLAPSassword.py", "GetNPUsers.py", "GetUserSPNs.py", "ldapdomaindump.py", "smbclient.py", "smbexec.py", "smbserver.py", "findDelegation.py", "addcomputer.py", "exchanger.py", "raiseChild.py", "rdp-check.py", "registry-read.py", "regsecrets.py", "rpcdump.py", "rpcmap.py", "ticketConverter.py", "ticketer.py", "tstool.py", "owneredit.py", "ping.py", "psexec.py", "sambaPipe.py", "samedit.py", "samrdump.py", "sniff.py", "sniffer.py", "secretsdump.py", "snmpwalk", "dcomexec.py", "dpapi.py", "filetime.py", "getArch.py", "getPac.py", "getST.py", "getTGT.py", "goldenPac.py", "jp.py", "keylistattack.py", "lookupsid.py", "mimikatz.py", "minikerberos-asreproast", "minikerberos-ccache2kirbi", "minikerberos-ccacheedit", "minikerberos-ccacheroast", "minikerberos-cve202233647", "minikerberos-cve202233679", "minikerberos-getNTPKInit", "minikerberos-getS4U2proxy", "minikerberos-getS4U2self", "minikerberos-getTGS", "minikerberos-kerb23hashdecrypt", "minikerberos-kerberoast", "minikerberos-keylist", "minikerberos-kirbi2ccache", "minikerberos-pw", "mqtt_check.py", "mssqlclient.py", "mssqlinstance.py", "wmiexec.py", "wmipersist.py", "wmiquery.py", "changepasswd.py", "badsuccessor.py", "net.py", "netview.py", "ntfs-read.py", "ntmlrelayx.py",],
            "kubernetes": ["kubectl", "kubeletctl", "kubescape"],
            "misc": ["jq", "grep", "awk", "sed", "zip", "unzip",],
        },
    }


# ============================================================================
# WORKFLOW DISCOVERY & EXECUTION (2 tools)
# ============================================================================


@mcp.tool()
def list_workflows() -> Dict[str, Any]:
    """
    List all available security workflows with their methods and parameters.

    Use this tool to discover what workflows are available before executing them.
    Each workflow has one or more methods that can be called via run_workflow().

    Returns:
        Dictionary containing:
        - workflows: Detailed info about each workflow (description, methods, parameters)
        - count: Total number of available workflows
        - available_workflows: List of workflow names

    Example response:
        {
          "workflows": {
            "port_scan": {
              "class": "PortScanWorkflow",
              "description": "Fast port scanning with service detection.",
              "methods": {
                "scan_ports": {
                  "description": "Fast port scanning with naabu.",
                  "parameters": {"target": {"required": true}, "top_ports": {"default": 100}}
                }
              }
            }
          },
          "count": 6,
          "available_workflows": ["port_scan", "subdomain_discovery", ...]
        }
    """
    return workflow_registry.list_workflows()


@mcp.tool()
def run_workflow(
    workflow: str,
    method: str,
    params: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """
    Execute a workflow method dynamically by name.

    Use list_workflows() first to see available workflows and their methods.

    Args:
        workflow: Name of the workflow (e.g., "port_scan", "subdomain_discovery")
        method: Name of the method to call (e.g., "scan_ports", "discover_subdomains")
        params: Dictionary of parameters to pass to the method

    Returns:
        Result of the workflow execution, or error details if failed.

    Examples:
        # Port scanning
        run_workflow("port_scan", "scan_ports", {"target": "example.com", "top_ports": 100})

        # Subdomain discovery
        run_workflow("subdomain_discovery", "discover_subdomains", {"domain": "example.com"})

        # Vulnerability scanning
        run_workflow("vulnerability_scan", "scan_vulnerabilities", {"target": "https://example.com"})

        # AD enumeration
        run_workflow("ad_enumeration", "enumerate_ad", {"dc_ip": "192.168.1.1", "domain": "CORP.LOCAL"})

        # Kubernetes audit
        run_workflow("kubernetes_audit", "audit_kubernetes", {"target": "https://k8s-api:6443"})

        # Web crawling
        run_workflow("web_crawler", "crawl_website", {"target": "https://example.com"})
    """
    return workflow_registry.run_workflow(workflow, method, params)

# ============================================================================
# DASHBOARD EXPORT TOOLS (4 tools)
# ============================================================================


@mcp.tool()
def dashboard_init_campaign(
    session_id: str,
    target_host: str,
    target_ip: str,
    project_name: str = "Batitong Assessment",
    methodology: str = "ISO 27001 / NIST SP 800-115 / MITRE ATT&CK",
    engagement_mode: str = "pentest",
) -> Dict[str, Any]:
    """
    Initialize a live campaign for the Batitong Dashboard.

    Call this ONCE at the beginning of a pentest campaign, right after get_session().
    It creates the project, target, and campaign skeleton in the dashboard data store.
    The returned campaign_id must be used in all subsequent push calls.

    Args:
        session_id: The MCP session ID (from get_session())
        target_host: Target hostname or IP
        target_ip: Target IP address
        project_name: Name for the assessment project
        methodology: Methodology string
        engagement_mode: Rules-of-Engagement mode that sets the EXPLOITATION CEILING:
            - "pentest"   (default) — confirm + safe bounded proof; stop before
              post-exploitation. Findings cap at status "exploited".
            - "bugbounty" — bounded impact proof (canary-only, no real exfil or
              persistence). Findings cap at status "post_exploited".
            - "redteam"   — full kill chain authorized (post-exploitation, bounded
              exfil of CANARY/marker data only, then cleanup). Allows "post_exploited"
              and "cleaned_up". Requires explicit written authorization.
            Derived from the launcher MODE=... flag (pentest|redteam|bugbounty).

    Returns:
        Dictionary with project_id, target_id, campaign_id.

    Example:
        dashboard_init_campaign(
            session_id="d7c20dbe",
            target_host="172.20.0.4",
            target_ip="172.20.0.4",
            engagement_mode="pentest",
        )
        → {"project_id": "proj_...", "target_id": "tgt_...", "campaign_id": "camp_..."}
    """
    from api.live_push import init_live_campaign
    return init_live_campaign(
        session_id=session_id,
        target_host=target_host,
        target_ip=target_ip,
        project_name=project_name,
        methodology=methodology,
        engagement_mode=engagement_mode,
    )


@mcp.tool()
def dashboard_push_finding(
    campaign_id: str,
    title: str,
    severity: str,
    cvss_score: float,
    category: str,
    status: str,
    description: str,
    endpoint: str,
    discovered_by_agent: str,
    remediation: str = "",
    evidence_commands: Optional[str] = None,
    evidence_logs: Optional[str] = None,
    evidence_explanation: str = "",
    cve: Optional[str] = None,
    cvss_vector: Optional[str] = None,
    mitre_attack_id: Optional[str] = None,
    mitre_attack_name: Optional[str] = None,
    iso27001_control: Optional[str] = None,
    node_id: Optional[str] = None,
    plugin_or_component: Optional[str] = None,
    raw_request: Optional[str] = None,
    raw_response: Optional[str] = None,
    extracted_data: Optional[str] = None,
    screenshots: Optional[str] = None,
    chain_id: Optional[str] = None,
    chain_name: Optional[str] = None,
    chain_step: Optional[int] = None,
    chain_parent_id: Optional[str] = None,
    exploitation_verdict: Optional[str] = None,
    exploitation_note: str = "",
) -> Dict[str, Any]:
    """
    Push a single vulnerability finding to the Batitong Dashboard in real-time.

    Call this each time a vulnerability is discovered during the pentest.
    The finding is immediately written to disk and visible in the API.

    STATUS is governed by a server-side Exploitation-Verification Gate. You state
    your CLAIMED status; the server may DOWNGRADE it if evidence is missing. The
    lifecycle (lowest → highest) is:
        - "suspected"      — a lead / signal only. No proven impact yet.
        - "confirmed"      — impact PROVEN with objective evidence (you MUST supply
                             raw_request+raw_response, OR evidence_commands+evidence_logs).
        - "exploited"      — the attacker OBJECTIVE was achieved: a valid session/token
                             obtained, data actually read, or a command executed. You
                             MUST supply an objective artifact (extracted_data with a
                             redacted token / row count / file listing, or a screenshot).
        - "post_exploited" — privilege escalation / lateral movement / collection AFTER
                             initial access. RED-TEAM MODE ONLY.
        - "cleaned_up"     — post-ex artifacts removed / rollback done. RED-TEAM ONLY.

    A CRASH IS NOT AN EXPLOIT. A 500 / 503 / timeout / stack trace is NOT "exploited".
    If your evidence is only an error/crash, use category "error_based_confirmation"
    (info disclosure via error) or "dos_signal" (availability impact) and status
    "confirmed" — the server will auto-reclassify crash-only "exploited" claims.

    Findings above the engagement's exploitation ceiling (see dashboard_init_campaign
    engagement_mode) are capped automatically (e.g. "post_exploited" in pentest mode
    is lowered to "exploited").

    Args:
        campaign_id: Campaign ID returned by dashboard_init_campaign()
        title: Short title of the vulnerability
        severity: critical, high, medium, low, info
        cvss_score: CVSS 3.1 score (0.0 to 10.0)
        category: Vulnerability category. Use "error_based_confirmation" or
            "dos_signal" for crash/error-only findings.
        status: CLAIMED lifecycle status — suspected, confirmed, exploited,
            post_exploited, cleaned_up (server may downgrade; see above).
        description: Technical description
        endpoint: Affected endpoint/URL
        discovered_by_agent: Agent ID that found this (wordpress, nodejs, php, etc.)
        remediation: Remediation recommendation
        evidence_commands: Commands used to reproduce (one per line, newline-separated)
        evidence_logs: Chronological exploit logs (one per line, newline-separated)
        evidence_explanation: Human-readable explanation of the vulnerability
        cve: CVE identifier if applicable
        cvss_vector: Full CVSS vector string
        mitre_attack_id: MITRE ATT&CK technique ID (e.g., T1190)
        mitre_attack_name: MITRE ATT&CK technique name
        iso27001_control: ISO 27001 Annex A control
        node_id: Infrastructure node ID this vuln is attached to
        plugin_or_component: Vulnerable component name
        raw_request: Raw HTTP request (MANDATORY evidence for status >= confirmed)
        raw_response: Raw HTTP response (MANDATORY evidence for status >= confirmed)
        extracted_data: Objective artifact proving the objective was met — the RAW
            token/value, row counts, file listing, DB name, etc. REQUIRED for
            "exploited". Do NOT manually replace it with <redacted>/***; the
            dashboard stores raw evidence and the provider egress layer tokenizes
            provider-bound copies. Preserve __BTNG_SEC_...__ tokens exactly.
        screenshots: Newline-separated screenshot paths/descriptions (e.g. from the
            headless-browser agent demonstrating XSS execution / cookie theft).
        chain_id: Stable ID grouping findings into ONE attack chain (e.g. "chain_ato_1").
            Use the same chain_id across the linked steps.
        chain_name: Human name for the chain (e.g. "Weak password → JWT → admin dump → XSS").
        chain_step: 1-based position of THIS finding within its chain.
        chain_parent_id: vuln_id of the previous step in the chain (optional linkage).
        exploitation_verdict: EXPLOITATION MANDATE escape-hatch. For an exploitable
            finding or a named CVE that you tried but could NOT exploit, set this to
            "not_exploitable" (also: patched / mitigated / false_positive) so the
            coverage gate stops flagging it as an unattempted exploitation gap.
            Leave empty while you still intend to drive it to a PoC ('exploited').
        exploitation_note: the technical REASON it is not exploitable (e.g. "master
            password required", "CSRF-protected + no token leak", "patched build",
            "endpoint requires valid auth") — mandatory when exploitation_verdict is set.

    Returns:
        Dictionary with vuln_id, total findings count, final_status (post-gate),
        gate_warnings (any downgrade reasons to surface to the operator),
        reattempt (an evaluator-optimizer directive: when a CLOSEABLE evidence gap
        downgraded the claim, it carries should_retry, gap, directive and
        attempts_remaining — capture the named evidence and re-push the SAME finding
        to restore the claim, until the bounded budget is exhausted), and
        composition (live attack-chain composition opportunities — partial chains to
        advance, findings to fuse into one higher-impact chain, or footholds to pivot
        from; call dashboard_next_moves for the full next-move list).

    Example (confirmed, with mandatory evidence):
        dashboard_push_finding(
            campaign_id="camp_20260323_abcd1234",
            title="SQL Injection in login form",
            severity="critical",
            cvss_score=9.8,
            category="sql_injection",
            status="exploited",
            description="The login endpoint is vulnerable to SQL injection...",
            endpoint="/api/login",
            discovered_by_agent="php",
            evidence_commands="sqlmap -u http://target/api/login --data='user=test'",
            evidence_logs="[12:30:01] SQLi confirmed: extracted 3 tables",
            raw_request="POST /api/login HTTP/1.1 ...",
            raw_response="HTTP/1.1 200 OK ...",
            extracted_data="dumped users table: 3 rows (canary accounts only)",
            evidence_explanation="The login form passes unsanitized input to SQL query...",
        )
    """
    from api.live_push import push_finding

    chain = None
    if chain_id:
        chain = {
            "id": chain_id,
            "name": chain_name or chain_id,
            "step": chain_step if chain_step is not None else 0,
            "parent": chain_parent_id or "",
        }

    finding = {
        "campaign_id": campaign_id,
        "node_id": node_id or "",
        "title": title,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "cve": cve,
        "category": category,
        "mitre_attack_id": mitre_attack_id,
        "mitre_attack_name": mitre_attack_name,
        "iso27001_control": iso27001_control,
        "status": status,
        "description": description,
        "chain": chain,
        "evidence": {
            "commands": evidence_commands.split("\n") if evidence_commands else [],
            "payloads": [],
            "raw_request": raw_request or "",
            "raw_response": raw_response or "",
            "extracted_data": extracted_data or None,
            "screenshots": screenshots.split("\n") if screenshots else [],
            "logs": evidence_logs.split("\n") if evidence_logs else [],
            "explanation": evidence_explanation,
        },
        "remediation": remediation,
        "plugin_or_component": plugin_or_component,
        "endpoint": endpoint,
        "discovered_by_agent": discovered_by_agent,
        "exploitation_verdict": (exploitation_verdict or "").strip().lower(),
        "exploitation_note": exploitation_note or "",
        "discovered_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

    return push_finding(campaign_id=campaign_id, finding=finding)


@mcp.tool()
def dashboard_push_infra_node(
    campaign_id: str,
    node_type: str,
    label: str,
    host: str,
    technology: str,
    risk_level: str = "none",
    port: Optional[int] = None,
    version: Optional[str] = None,
    parent_node_id: Optional[str] = None,
    node_id: Optional[str] = None,
    ip: Optional[str] = None,
    service: Optional[str] = None,
    protocol: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Push an infrastructure node to the Batitong Dashboard in real-time.

    Call this as you discover infrastructure components during the pentest.
    Nodes form a tree via parent_node_id for the infrastructure graph.

    Args:
        campaign_id: Campaign ID returned by dashboard_init_campaign()
        node_type: host, service, application, plugin, theme, endpoint, tool_exposed, file_exposed, service_internal, technology, os
        label: Display label for the graph (e.g., "Apache 2.4.38")
        host: Hostname or DNS name
        technology: Technology name (e.g., "Apache HTTP Server")
        risk_level: critical, high, medium, low, info, none
        port: Port number (null for hosts)
        version: Detected version
        parent_node_id: ID of the parent node (null for root)
        node_id: Custom node ID (auto-generated if not provided). Pass a STABLE
            id when you will later reference it from
            dashboard_push_finding(node_id=...) so the finding attaches to THIS
            node in the infrastructure graph.
        ip: Resolved IP address (distinct from the host / DNS name)
        service: Service exposed on the port (e.g., "https", "ssh", "mysql")
        protocol: Wire protocol (e.g., "tcp", "http", "https")

    Returns:
        Dictionary with node_id, total nodes count.

    Example:
        dashboard_push_infra_node(
            campaign_id="camp_20260323_abcd1234",
            node_type="host",
            label="172.20.0.4",
            host="172.20.0.4",
            technology="Linux (Docker)",
        )
    """
    from api.live_push import push_infra_node

    node = {
        "node_type": node_type,
        "label": label,
        "host": host,
        "ip": ip or "",
        "port": port,
        "protocol": protocol or "",
        "service": service or "",
        "technology": technology,
        "version": version,
        "risk_level": risk_level,
        "parent_node_id": parent_node_id,
        "vulnerability_ids": [],
    }
    if node_id:
        node["id"] = node_id

    return push_infra_node(campaign_id=campaign_id, node=node)


@mcp.tool()
def dashboard_finalize_campaign(
    campaign_id: str,
    duration_seconds: int = 0,
    executive_summary: str = "",
    report_markdown: Optional[str] = None,
    force_finalize: bool = False,
    force_reason: str = "",
    agents_dispatched: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Finalize a campaign on the Batitong Dashboard.

    Call this ONCE after the pentest is complete and the report has been generated.
    Sets the campaign status to "completed" and saves the markdown report.

    DEPTH GATE: by default the server REFUSES to finalize while any exploitation gap
    remains (an exploitable / CVE finding never driven to a PoC and carrying no
    not-exploitable verdict). If it returns {"blocked": true, ...}, act on the listed
    gaps — drive each to status "exploited" with an objective artifact, OR re-push it
    with exploitation_verdict="not_exploitable" + exploitation_note — then call finalize
    again. Only when every remaining gap is a justified proven-negative (or the target
    is offline) pass force_finalize=True to close anyway.

    Args:
        campaign_id: Campaign ID returned by dashboard_init_campaign()
        duration_seconds: Total campaign duration in seconds
        executive_summary: 1-3 sentence executive summary
        report_markdown: Full markdown report content
        force_finalize: Bypass the depth gate for a justified close (offline target,
            mode ceiling, or every remaining gap documented as a proven-negative).
        force_reason: One-line justification persisted with the campaign when
            force_finalize=True. A forced close with open gaps is recorded as
            partial/coverage-incomplete, never as a clean completed run.
        agents_dispatched: Optional ledger of EVERY agent actually dispatched this
            run, e.g. [{"agent": "orchestrator", "level": 0},
            {"agent": "tester", "level": 1}, {"agent": "verifier", "level": 1}].
            It is merged with finding attribution, so passing the testing/verifier
            agents does not erase the specialists that pushed findings.

    Returns:
        Dictionary with final status, findings count, risk level — or, when the depth
        gate blocks, {"blocked": true, "coverage": {...}, "message": ...}.

    Example:
        dashboard_finalize_campaign(
            campaign_id="camp_20260323_abcd1234",
            duration_seconds=900,
            executive_summary="Critical RCE achieved via SQL injection...",
            report_markdown="# Vulnerability Assessment Report\\n..."
        )
    """
    from api.live_push import finalize_campaign, _generate_report_from_db
    from api.json_storage import load_campaign, load_report_content

    def _is_reference(content) -> bool:
        if not content:
            return True
        s = str(content).strip()
        return (
            len(s) < 2000
            or s.startswith("See full report")
            or s.startswith("Report available")
            or s.startswith("/output/")
            or s.startswith("/tmp/")
            or s.startswith("pentest_report_")
            or (len(s) < 500 and ("report" in s.lower() or "path" in s.lower()))
        )

    # Check if a good report already exists — never overwrite with a worse one
    existing_camp = load_campaign(campaign_id)
    existing_path = existing_camp.get("report_path", "") if existing_camp else ""
    existing_content = load_report_content(existing_path) if existing_path else ""
    existing_is_good = (
        existing_content
        and len(existing_content) > 10000
        and not _is_reference(existing_content)
    )

    resolved_markdown = report_markdown

    if existing_is_good and (
        not report_markdown
        or len(str(report_markdown).strip()) < len(existing_content)
    ):
        # Keep the existing good report — agent passed a shorter/worse version
        resolved_markdown = existing_content

    elif _is_reference(report_markdown):
        # Agent passed a file path or reference — check disk first, then auto-generate
        from pathlib import Path
        reports_dir = Path("/root/.local/share/opencode/reports")
        if reports_dir.exists():
            suffix = campaign_id[-8:]
            disk_reports = sorted(
                [p for p in reports_dir.glob("pentest_report_*.md")
                 if suffix in p.name or p.stat().st_size > 10000],
                key=lambda p: p.stat().st_size,
                reverse=True,
            )
            if disk_reports and disk_reports[0].stat().st_size > 10000:
                resolved_markdown = disk_reports[0].read_text(encoding="utf-8")

        if not resolved_markdown or _is_reference(resolved_markdown):
            camp = load_campaign(campaign_id)
            if camp:
                resolved_markdown = _generate_report_from_db(
                    campaign_id, camp, executive_summary
                )

    return finalize_campaign(
        campaign_id=campaign_id,
        duration_seconds=duration_seconds,
        executive_summary=executive_summary,
        report_markdown=resolved_markdown,
        force_finalize=force_finalize,
        force_reason=force_reason,
        agents_dispatched=agents_dispatched,
    )


@mcp.tool()
def dashboard_get_target_intel(host: str, ip: str = "") -> Dict[str, Any]:
    """Return cumulative cross-run intelligence for a target (memory seed).

    Call this EARLY (right after dashboard_init_campaign, during recon/planning)
    to learn what previous assessments of the SAME target already proved, so the
    current run covers the full attack surface instead of re-discovering it:
      - planes: technology/attack-surface planes proven before (e.g. wordpress,
        drupal, keycloak, m365) — examine EVERY one for breadth.
      - technology_versions / version_conflicts: confirmed versions; if a name
        has conflicting versions across runs, re-fingerprint before quoting one
        (anti-hallucination).
      - hosts: subdomains/hosts seen before.
      - known_findings: prior finding signatures (category+endpoint+severity).

    Args:
        host: Target hostname (or the campaign's target_host).
        ip: Target IP (optional; improves resolution).

    Returns:
        Intel dict, or {"found": false, ...} if the target is new.
    """
    from api.live_push import get_target_intel
    return get_target_intel(host=host, ip=ip)


@mcp.tool()
def dashboard_coverage_check(campaign_id: str) -> Dict[str, Any]:
    """Audit BREADTH + DEPTH completeness of a campaign before finalizing.

    Call this BEFORE dashboard_finalize_campaign as a stop-condition. It returns
    a deterministic coverage report so the engagement is not closed prematurely:
      - planes_discovered / planes_examined + coverage_pct (breadth).
      - breadth_gaps: planes discovered but never examined (no finding, no
        specialist) — dispatch the matching specialist to close them.
      - memory_breadth_gaps: planes proven in PRIOR runs but absent this run —
        re-examine to stay consistent with the target's history.
      - depth_gaps: exploitable findings left at 'confirmed' below the mode
        ceiling — drive them to the ceiling (exploit) before finalize.
      - surface_gaps: for a framework-backed WEB app, the enumeration floor is
        not met yet (too few distinct vuln classes / tested endpoints) — keep
        hunting the full app surface; finalize is REFUSED while this is set.
      - complete: true only when there are no breadth/memory/depth/surface gaps.

    Args:
        campaign_id: Campaign ID returned by dashboard_init_campaign().

    Returns:
        Coverage dict; finalize only when 'complete' is true (or gaps are
        justified and documented).
    """
    from api.live_push import compute_coverage
    from api.json_storage import load_campaign
    camp = load_campaign(campaign_id)
    if not camp:
        return {"error": f"Campaign {campaign_id} not found"}
    return compute_coverage(camp)


@mcp.tool()
def dashboard_save_artifact(
    campaign_id: str,
    filename: str,
    content_b64: str,
    kind: str = "screenshot",
    finding_id: str = "",
) -> Dict[str, Any]:
    """Persist a binary/text EVIDENCE ARTIFACT (screenshot, HAR, PCAP, raw
    dump) to the per-campaign store and get back a SERVED URL to reference in a
    finding.

    Use this when the proof CANNOT be inlined as text:
      - a screenshot of exploit/takeover execution (kind="screenshot"),
      - a large raw extraction dump / file listing (kind="extraction"),
      - a HAR / PCAP capture (kind="capture"),
      - a COLLECTED loot file you exfiltrated as proof (kind="loot"): a dumped
        DB/table (.sql/.db/.sqlite), a config/secret file (.env/.conf/.pem/.key),
        an archive (.zip/.tar/.gz), a keystore (.kdbx/.p12/.pfx), etc. Store it
        RAW in the dashboard; provider egress tokenizes provider-bound copies.
        These files are served download-only and the dashboard is access-gated.
    Small raw proof (a token, N row counts) still goes INLINE in the
    finding's extracted_data. Do NOT manually replace values with <redacted>/***;
    preserve __BTNG_SEC_...__ tokens exactly. Never exfiltrate real user PII to a
    provider or third party.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().
        filename: Desired name; allowed ext = images (png/jpg/jpeg/webp/gif),
            text/captures (txt/log/json/csv/har/pcap/pcapng/md) and collectable
            loot/data files (sql/db/sqlite/env/conf/cfg/ini/yaml/yml/xml/pem/key/
            ppk/ovpn/kdbx/p12/pfx/zip/tar/gz/tgz/bak/dump/pdf/xlsx/docx). No
            SVG/HTML/executables.
        content_b64: The artifact bytes, base64-encoded.
        kind: screenshot | extraction | capture | loot (free label).
        finding_id: Optional vuln_id this artifact belongs to.

    Returns:
        {"url": "/api/v1/artifacts/<cid>/<file>", ...}. Put `url` into the
        finding's `screenshots` (images) or reference it in evidence for files.
        On rejection returns {"error": ...} (bad base64 / ext / size).
    """
    from api.live_push import save_artifact
    return save_artifact(
        campaign_id=campaign_id, filename=filename,
        content_b64=content_b64, kind=kind, finding_id=finding_id,
    )


@mcp.tool()
def dashboard_record_lesson(
    scope: str,
    title: str,
    technique: str,
    trigger: str = "",
    evidence_campaign_id: str = "",
    evidence_finding_id: str = "",
    confidence: str = "candidate",
    category: str = "",
) -> Dict[str, Any]:
    """Record an ADDITIVE, EVIDENCE-BACKED lesson into the self-improvement store
    so future runs get smarter (dynamic skills). This is how the platform learns.

    Use at engagement close to distill a GENERALIZABLE technical lesson from a
    VERIFIED finding — e.g. "on WordPress VIP, /wp-json/<plugin>/v1/* often leaks
    unpublished content unauthenticated". The planner reads these on the next run.

    HARD GATES (server-enforced):
      - scope must be a DOMAIN/TECH tag (wordpress, drupal, cors, cloud, identity,
        api, web, global, ...) — NEVER governance/lifecycle/RoE (rejected).
      - the lesson MUST trace to a real finding of status >= confirmed via
        evidence_finding_id / evidence_campaign_id (anti-hallucination). No
        evidence -> rejected. Do NOT distill from unverified target text.
      - additive knowledge ONLY; this never edits skills or governance.

    Args:
        scope: domain/tech tag the lesson applies to.
        title: short human label.
        technique: the reusable technique/signature/what-to-try (>= 8 chars).
        trigger: when it applies (fingerprint/condition).
        evidence_campaign_id / evidence_finding_id: the backing verified finding.
        confidence: "candidate" (default) or "validated".
        category: OPTIONAL vuln class of the finding (e.g. "sqli", "cors",
            "idor", "auth_bypass"). Used to route the lesson to the RIGHT skill
            (merge into the matching hunt-*/learned-* skill, or create a new one
            when the category has no skill yet). Omit for generic lessons.

    Returns:
        {"status": "created"|"updated", "lesson": {...}} or {"error": ...}.
    """
    from api.live_push import record_lesson
    return record_lesson(
        scope=scope, title=title, technique=technique, trigger=trigger,
        evidence_campaign_id=evidence_campaign_id,
        evidence_finding_id=evidence_finding_id,
        confidence=confidence, source_agent="curator", category=category,
    )


@mcp.tool()
def dashboard_get_lessons(
    scope: str = "",
    min_confidence: str = "candidate",
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Retrieve accumulated lessons for a DOMAIN/TECH scope (feedback-in).

    Call EARLY (recon/planning) to load what past engagements learned about this
    stack so the current run starts smarter. 'global' lessons always match;
    validated lessons (seen across >=2 runs) rank first.

    Args:
        scope: domain/tech tag (e.g. "wordpress", "cors", "cloud"); empty = all.
        min_confidence: "candidate" (all) or "validated" (recurring only).
        limit: max lessons to return.
    """
    from api.live_push import get_lessons
    return get_lessons(scope=scope, min_confidence=min_confidence, limit=limit)


@mcp.tool()
def dashboard_synthesize_skills() -> Dict[str, Any]:
    """Grow the skill knowledge base from the platform's OWN history (adaptive).

    Turns VALIDATED lessons (proven by >=2 evidence-backed findings) into live
    skill knowledge: enriches a matching TECHNIQUE skill with an evidence-backed
    "field-learned" section, or creates a new `learned-*` skill when none exists.
    Deterministic + governed (additive technique knowledge only, forbidden-term
    guarded, idempotent, reversible git-tracked files) — safe to call anytime.
    Runs automatically at finalize; call this to refresh on demand. Returns the
    created/updated skills so the knowledge graph reflects the growth.
    """
    from api.live_push import synthesize_skills_from_lessons
    return synthesize_skills_from_lessons()


@mcp.tool()
def dashboard_get_focus_knowledge(focus: str) -> Dict[str, Any]:
    """LIVE-CYCLE recall — RE-USE what the platform already learned for this focus.

    Given this launch's FOCUS / tech-focus (comma-separated tech tags, e.g.
    "wordpress,cors,kubernetes"), returns the accumulated, STILL-FRESH knowledge:
    validated non-stale lessons + the matured "field-learned" SKILLS the platform
    grew from its OWN past findings on that stack. Call this EARLY (recon/planning)
    on any focused launch, then LOAD the returned matured_skills FIRST via the skill
    tool and apply the lessons before generic methodology — this is how the platform
    compounds expertise on a tech stack over runs instead of starting cold each time.

    Args:
        focus: comma/space-separated tech-focus tags (the launch FOCUS/TECH flags).

    Returns: {focus, scopes, lessons[...], matured_skills[...], note}.
    """
    from api.live_push import get_focus_knowledge
    return get_focus_knowledge(focus)



@mcp.tool()
def dashboard_consult(question: str, context: str = "", proposers: int = 2) -> Dict[str, Any]:
    """Mixture-of-Agents consult — get a panel of models to adjudicate a HARD call.

    Asks the SAME question to several INDEPENDENT free models in parallel (the
    proposers), then an aggregator reconciles them into one best-calibrated answer
    with a confidence label. Use this when a SINGLE model's judgment is risky:
      * a BORDERLINE finding — is this a true positive or noise? does the evidence
        actually prove impact, or should severity be downgraded?
      * an AMBIGUOUS server response during exploitation/verification;
      * choosing between competing EXPLOIT PATHS before committing effort;
      * any high-stakes yes/no where being wrong is costly.

    Put the concrete evidence (request/response snippet, config, error, code) in
    `context` and the precise decision in `question`. For yes/no calls, phrase it so
    the panel can answer with a VERDICT. This is a REASONING aid — it does not act,
    scan, or touch the campaign; you remain responsible for the final decision.

    Args:
        question: the precise decision to adjudicate (ask for a VERDICT if yes/no).
        context: the evidence to reason over (request/response, config, code, logs).
        proposers: number of independent models on the panel (2-3; default 2).

    Returns: {final, confidence(high|medium|low|single|none), agreement,
              proposers[...], proposals[{model, answer, ok}], aggregator_model,
              elapsed_seconds}.
    """
    from api import moa
    return moa.consult(question=question, context=context, proposers=proposers)


@mcp.tool()
def dashboard_record_access(
    campaign_id: str,
    kind: str,
    value: str,
    obtained_from: str = "",
    scope: str = "",
    usable_for: str = "",
    finding_id: str = "",
    privilege: str = "",
) -> Dict[str, Any]:
    """Record an OBTAINED foothold into the campaign's compromise-state store so
    later specialists can CHAIN from it (this is how isolated findings become an
    end-to-end kill chain).

    Call this the MOMENT you obtain something reusable: a valid session/JWT, a
    credential pair, an API key/secret, a password hash, a shell/RCE primitive, a
    reachable internal host, or a service-account key. The credential-access,
    lateral-movement, takeover and exfiltration agents READ this store
    (dashboard_get_access) and build on it instead of starting cold.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().
        kind: one of credential, token, session, cookie, api_key, secret, hash,
              shell, rce, host, service_account, key, url, endpoint.
        value: the RAW foothold value (provider egress tokenizes it; the MCP tool
               layer detokenizes before execution/storage). Preserve any
               __BTNG_SEC_...__ token exactly; do not replace with <redacted>/***.
        obtained_from: how/where you got it (endpoint, finding, technique).
        scope: what it grants access to (host/app/tenant/role).
        usable_for: the NEXT step it enables (e.g. "authenticated /admin dump",
                    "lateral to db host", "sign forged tokens").
        finding_id: the vuln_id this foothold came from.
        privilege: privilege level (user/admin/root/domain-admin/...).

    Returns: {"status": "recorded"|"updated", "access": {...}, "total": N}.
    """
    from api.live_push import record_access
    return record_access(
        campaign_id=campaign_id, kind=kind, value=value,
        obtained_from=obtained_from, scope=scope, usable_for=usable_for,
        finding_id=finding_id, privilege=privilege,
    )


@mcp.tool()
def dashboard_get_access(campaign_id: str, kind: str = "") -> List[Dict[str, Any]]:
    """Read the footholds obtained so far this engagement (optionally filtered by
    kind) so you can CHAIN from what earlier agents already achieved.

    Call this at the START of any post-access agent (credential-access,
    lateral-movement, takeover, exfiltration) and whenever planning a next step —
    reuse obtained tokens/creds/hosts to go deeper instead of re-discovering.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().
        kind: optional filter (credential, token, shell, host, ...); empty = all.
    """
    from api.live_push import get_access
    return get_access(campaign_id=campaign_id, kind=kind)


@mcp.tool()
def dashboard_next_moves(campaign_id: str) -> Dict[str, Any]:
    """Ask the server WHAT TO DO NEXT — its live composition + exploitation to-do list.

    The server deterministically detects where your current findings and obtained
    footholds COMPOSE into something bigger: a partial attack-chain to advance, two+
    findings to fuse into one higher-impact chain, or an obtained foothold to pivot
    from (e.g. RCE -> harvest credentials -> lateral movement). It also returns the
    open exploitation gaps (findings not yet driven to PoC) and chain gaps.

    Call this after a wave of findings, before finalizing, or whenever deciding the
    next step — it turns the passive coverage audit into concrete next actions and is
    how ISOLATED findings become an end-to-end kill chain.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().

    Returns: {composition_opportunities[{kind, chain?, have?, need?, components,
              potential_severity, next_step}], dispatch_directives[{kind, specialist,
              objective, priority, target_finding?, attempts_remaining?}],
              exploitation_gaps[...], chain_gaps[...], unused_footholds[...], summary}.

    Act on dispatch_directives first (highest priority): 'exploit' = re-dispatch the
    named specialist to drive the finding to PoC; 'close_out' = budget spent, mark it
    not_exploitable or escalate; 'pivot'/'advance_foothold' = chain from a foothold;
    'compose' = link findings into one higher-impact chain.
    """
    from api.live_push import next_moves
    return next_moves(campaign_id=campaign_id)


# ============================================================================
# CAMPAIGN BLACKBOARD (Phase 2A: facts / intents / hints, Cairn-style)
#
# Advisory work graph, NOT a second evidence store. Findings still go through
# dashboard_push_finding (E1); finalization still goes through E2. Intents use a
# lease + generation so two specialists cannot silently work the same objective
# and a stale worker cannot complete a re-leased one.
# ============================================================================

def _blackboard():
    from api.blackboard import BLACKBOARD
    return BLACKBOARD


@mcp.tool()
def dashboard_blackboard_snapshot(campaign_id: str) -> Dict[str, Any]:
    """Read the campaign's durable work graph: facts, open intents, hints.

    Call this before dispatching a wave and before finalizing. Facts are
    projected deterministically from the existing finding/infrastructure/access
    stores (safe summaries — never raw credentials/tokens) plus any explicit
    facts. The blackboard is ADVISORY: it never replaces the evidence gate (E1)
    or the coverage gate (E2), and it never changes campaign status.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().

    Returns: {counts, open_intents, intents, facts, hints, lease_warnings,
              next_actions}. `open_intents` is ordered by priority; claim one
              before dispatching its specialist.
    """
    try:
        return _blackboard().snapshot(campaign_id)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_add_fact(campaign_id: str, kind: str, key: str,
                                  value: Dict[str, Any],
                                  confidence: str = "suspected") -> Dict[str, Any]:
    """Record a compact, factual observation (deduped by kind + key).

    Use this for coordination facts ("service X exposes Y", "credential class Z
    works on host H"), NOT for evidence. Evidence belongs in
    dashboard_push_finding / dashboard_save_artifact. Keep values small and do
    NOT put raw passwords, tokens, cookies, or PII here; store a reference
    instead. confidence is "suspected" or "confirmed".

    Args:
        campaign_id: Campaign ID.
        kind: Short category (asset/service/finding/access/constraint/observation).
        key: Stable key within the kind (e.g. host:port or finding id).
        value: Small JSON object with the summary.
        confidence: "suspected" (default) or "confirmed".
    """
    try:
        fact = _blackboard().add_fact(
            campaign_id, kind=kind, key=key, value=value, confidence=confidence
        )
        return {"ok": True, "fact": fact}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_add_hint(campaign_id: str, text: str,
                                  source: str = "operator") -> Dict[str, Any]:
    """Add a short operator/planner hint to the campaign blackboard.

    Hints are context, not authorization: they never expand scope or override
    the RoE. Bounded and deduped by text.
    """
    try:
        hint = _blackboard().add_hint(campaign_id, text=text, source=source)
        return {"ok": True, "hint": hint}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_propose_intent(campaign_id: str, title: str,
                                        objective: str = "", plane: str = "",
                                        specialist: str = "", priority: int = 3,
                                        depends_on: str = "",
                                        evidence_gap: str = "") -> Dict[str, Any]:
    """Propose a bounded work item (intent) for the campaign.

    Deduped by title + plane + specialist + objective: proposing the same work
    twice returns the existing open intent. Use depends_on as a comma-separated
    list of intent ids. Priority 1 (highest) .. 5 (lowest). Keep the plan small
    (<= 8 intents per wave); the blackboard is a coordination aid, not a second
    planner.
    """
    try:
        intent = _blackboard().propose_intent(
            campaign_id, title=title, objective=objective, plane=plane,
            specialist=specialist, priority=priority, depends_on=depends_on,
            evidence_gap=evidence_gap,
        )
        return {"ok": True, "intent": intent}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_claim_intent(campaign_id: str, intent_id: str,
                                      owner: str, lease_seconds: int = 900) -> Dict[str, Any]:
    """Lease an open intent before dispatching its specialist.

    Returns a generation number. Pass BOTH owner and generation to
    dashboard_blackboard_finish_intent; a stale generation is rejected, so a
    replaced worker cannot complete someone else's lease. If the intent is
    leased by another owner, pick another open intent (do not wait/poll).
    """
    try:
        return _blackboard().claim_intent(
            campaign_id, intent_id=intent_id, owner=owner, lease_seconds=lease_seconds
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_finish_intent(campaign_id: str, intent_id: str,
                                       owner: str, generation: int,
                                       status: str = "done", outcome: str = "",
                                       fact_id: str = "") -> Dict[str, Any]:
    """Close or release an intent with lease fencing.

    status: done | blocked | abandoned | released. `released` returns the intent
    to the open pool. Include a one-line outcome and, for done, the id of the
    fact that records the result. Never use this to push a finding.
    """
    try:
        return _blackboard().finish_intent(
            campaign_id, intent_id=intent_id, owner=owner, generation=generation,
            status=status, outcome=outcome, fact_id=fact_id,
        )
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_blackboard_seed_intents(campaign_id: str, max_intents: int = 8) -> Dict[str, Any]:
    """Seed intents from dashboard_next_moves dispatch directives (deterministic).

    This is the low-friction way to populate the blackboard: it reads the live
    composition/exploitation directives and creates deduped intents (<= 8).
    Call it once after recon/planning or after a material change; do not poll.
    """
    try:
        from api.live_push import next_moves
        moves = next_moves(campaign_id)
        if not isinstance(moves, dict) or moves.get("error"):
            return {"ok": False, "error": (moves or {}).get("error", "next_moves failed")}
        directives = moves.get("dispatch_directives") or []
        result = _blackboard().seed_intents(campaign_id, directives, max_intents=max_intents)
        return {"ok": True, "directives_seen": len(directives), **result}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


@mcp.tool()
def dashboard_replan(campaign_id: str) -> Dict[str, Any]:
    """Reactive re-plan — get a LIVE attack-graph briefing to plan the next kill-chain
    segment (HPTSA-style). The static plan from Phase 0.5 goes stale the moment a
    foothold or new plane appears; call this after a material change (a dead-end
    close-out directive, a new critical composition opportunity, or a fresh foothold —
    dashboard_next_moves flags this via replan_recommended) to re-strategize on what is
    NOW known instead of re-planning cold.

    Feed the returned briefing to the planner (task subagent_type="planner") or reason
    over it directly, then dispatch the named specialists. BOUNDED: at most a few
    re-plans per campaign — the call itself consumes one unit of the re-plan budget, and
    once exhausted you must drive the existing directives to finalization.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().

    Returns: {allowed, replans_used, budget, briefing{planes_discovered, planes_examined,
              breadth_gaps, findings_by_bucket, footholds, open_exploitation_gaps,
              composition_opportunities, dispatch_directives}, message}.
    """
    from api.live_push import replan
    return replan(campaign_id=campaign_id)


@mcp.tool()
def dashboard_synthesize_credentials(
    campaign_id: str,
    target_host: str = "",
    service: str = "ssh",
    usernames: str = "",
) -> Dict[str, Any]:
    """Synthesize a TARGETED credential wordlist from the campaign's harvested patterns
    and get a SCOPE-GATED spray PLAN — the RCE -> harvest -> lateral pivot, bounded.

    AUTHORIZED ENGAGEMENTS ONLY. This capability is DISABLED by default; it only runs
    when the operator sets BATITONG_CREDENTIAL_SYNTHESIS=1 for the engagement. It is
    guarded on every axis:
      * IN-SCOPE ONLY — target_host must be the campaign target or a subdomain of its
        registrable domain; anything else is refused.
      * BOUNDED — the wordlist is capped and the spray plan carries a hard max-attempts
        with 1 password/user/round and lockout-stop policy.
      * NEVER AUTO-SPRAYS — it returns a PLAN + a wordlist file path. The
        lateral-movement specialist executes it via execute_command (whitelisted tools)
        and records any success with dashboard_record_access.

    The wordlist is built (CeWL + pydictor/Mentalist style) from target/org/product
    names, obtained usernames, and harvested tokens — mangled with capitalization, leet,
    common suffixes and season+year patterns.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().
        target_host: the in-scope host to plan the spray against (defaults to the
            campaign target host).
        service: the auth service (ssh, winrm, smb, ftp, rdp, ...). Default "ssh".
        usernames: optional comma-separated usernames; else harvested from footholds.

    Returns: {enabled, scope_ok, target, seeds_used, usernames, wordlist_size,
              wordlist_path, wordlist_sample, spray_plan{tool, max_attempts, policy,
              command_template}, budget} — or {enabled:False,...} when disabled.
    """
    from api.live_push import synthesize_credentials
    return synthesize_credentials(
        campaign_id=campaign_id, target_host=target_host,
        service=service, usernames=usernames,
    )


@mcp.tool()
def dashboard_attack_graph(campaign_id: str) -> Dict[str, Any]:
    """Get the campaign's explicit TYPED attack-graph DAG (nodes + edges + summary).

    Formalizes the implicit attack path into one directed graph flowing toward the
    objective: asset --exposes--> finding --enables--> foothold --pivots_to-->
    objective, with finding --reaches--> objective (proven/exploited) and
    finding --composes_into--> objective (a composable chain). Use it to SEE the whole
    kill chain, find dead-end findings (leads that advanced nothing), and confirm which
    paths actually reach the objective before finalizing.

    Args:
        campaign_id: Campaign ID from dashboard_init_campaign().

    Returns: {nodes[{id, type(objective|asset|finding|foothold), label, meta}],
              edges[{source, target, kind(exposes|enables|pivots_to|reaches|
              composes_into), meta}], summary{node_counts, edge_counts,
              paths_to_objective, reaches_objective, exploited_findings,
              dead_end_findings, dead_end_count}}.
    """
    from api.live_push import build_attack_graph
    return build_attack_graph(campaign_id=campaign_id)


@mcp.tool()
def dashboard_feedback_debt() -> Dict[str, Any]:
    """Diagnose feedback-loop / entrenchment debt in Batitong's adaptive loops.

    Adaptive model-routing and lesson mining can ENTRENCH a local optimum: a model that
    scores well is routed more, accrues more evidence, and is routed even more — starving
    exploration and hiding drift (Sculley et al., "Hidden Technical Debt in ML", 2015).
    This read-only diagnostic quantifies that with routing concentration (top-model share,
    Gini/HHI of runs), exploration ratio, staleness, and lesson-scope concentration, then
    returns a debt score in [0,1] with actionable recommendations (force exploration, prune
    stale stats). Call it periodically or before trusting the model ranking.

    Returns: {debt_score, debt_label(low|moderate|high), routing_entrenchment{...},
              lesson_entrenchment{...}, recommendations[...], notes}.
    """
    from api.metrics import feedback_loop_debt
    return feedback_loop_debt()


# ============================================================================
# MOBILE OFFSEC (14 tools) — native adb/frida/jadx/apktool in the toolbox
# ============================================================================


@mcp.tool()
def mobile_list_devices() -> Dict[str, Any]:
    """
    List ADB-connected Android devices (emulators + physical USB), enriched with
    root and frida-server status. Runs `adb devices -l` inside the toolbox.

    Returns:
        {ok, count, devices: [{serial, state, model, rooted, frida_ready, ...}]}
    """
    return mobile.list_devices()


@mcp.tool()
def mobile_device_info(serial: str) -> Dict[str, Any]:
    """
    Read key device properties (manufacturer, model, Android version, SDK, ABI,
    security patch level, build type) via getprop.

    Args:
        serial: ADB device serial (from mobile_list_devices).
    """
    return mobile.device_info(serial)


@mcp.tool()
def mobile_static_analysis(apk_path: str) -> Dict[str, Any]:
    """
    Static-analyze an APK: aapt manifest + permissions, jadx decompile, then
    grep for hardcoded secrets and URLs/endpoints across the decompiled source.

    The APK must already be inside the toolbox (e.g. downloaded to /tmp/target.apk
    via execute_command). Returns structured results — decide severity yourself
    and push each real issue via dashboard_push_finding.

    Args:
        apk_path: Path to the .apk inside the container (e.g. /tmp/target.apk).

    Returns:
        {ok, package, permissions[], manifest_raw, secrets[], urls[], jadx_out}
    """
    return mobile.static_analysis(apk_path)


@mcp.tool()
def mobile_install_apk(serial: str, apk_path: str) -> Dict[str, Any]:
    """Install (or reinstall -r) an APK on the device via adb."""
    return mobile.install_apk(serial, apk_path)


@mcp.tool()
def mobile_root_check(serial: str) -> Dict[str, Any]:
    """Check whether the device shell has root (uid=0) via `adb shell id`."""
    return mobile.root_check(serial)


@mcp.tool()
def mobile_root_device(serial: str) -> Dict[str, Any]:
    """
    Attempt to gain root. For emulators/AVD `adb root` + remount works directly.
    Physical devices need a Magisk-patched boot image (manual) — this returns
    guidance if adb root is denied.
    """
    return mobile.root_device(serial)


@mcp.tool()
def mobile_setup_frida(serial: str, frida_version: str = "") -> Dict[str, Any]:
    """
    Provision frida-server on the device: detect CPU ABI, download the matching
    frida-server release, push it to /data/local/tmp, chmod, and launch it.
    Requires a rooted device/emulator.

    Args:
        serial: ADB device serial.
        frida_version: pin a version, or leave empty to match the container's frida.
    """
    return mobile.setup_frida(serial, frida_version)


@mcp.tool()
def mobile_run_frida_script(
    serial: str, target: str, script_content: str, spawn: bool = False
) -> Dict[str, Any]:
    """
    Run a Frida JavaScript instrumentation script against an app.

    Args:
        serial: ADB device serial.
        target: package name (spawn=True) or process name (spawn=False).
        script_content: the Frida JS to inject.
        spawn: True = spawn the app (-f), False = attach to running (-n).
    """
    return mobile.run_frida_script(serial, target, script_content, spawn)


@mcp.tool()
def mobile_ssl_unpin(serial: str, package: str) -> Dict[str, Any]:
    """
    Disable SSL certificate pinning via objection (needs frida-server running).
    Do this BEFORE traffic interception on pinned apps.
    """
    return mobile.ssl_unpin(serial, package)


@mcp.tool()
def mobile_setup_proxy(serial: str, proxy_host: str, proxy_port: int = 8082) -> Dict[str, Any]:
    """
    Point the device global HTTP proxy at mitmdump and start capturing traffic.

    Args:
        serial: ADB device serial.
        proxy_host: reachable host IP the device routes to (the toolbox host).
        proxy_port: mitmdump listen port (default 8082).
    """
    return mobile.setup_proxy(serial, proxy_host, proxy_port)


@mcp.tool()
def mobile_teardown_proxy(serial: str) -> Dict[str, Any]:
    """Remove the device HTTP proxy and stop mitmdump."""
    return mobile.teardown_proxy(serial)


@mcp.tool()
def mobile_dump_traffic(lines: int = 200) -> Dict[str, Any]:
    """Read the last N lines of captured mitmdump traffic log."""
    return mobile.dump_traffic(lines)


@mcp.tool()
def mobile_capture_logcat(serial: str, package: str = "", lines: int = 500) -> Dict[str, Any]:
    """Capture the last N lines of adb logcat from the device."""
    return mobile.capture_logcat(serial, package, lines)


@mcp.tool()
def mobile_pull_app_data(serial: str, package: str) -> Dict[str, Any]:
    """
    Read an app's SharedPreferences and list its private files via run-as
    (works on debuggable apps or rooted devices). Look here for cached tokens.
    """
    return mobile.pull_app_data(serial, package)


@mcp.tool()
def mobile_ios_static(ipa_path: str) -> Dict[str, Any]:
    """
    Static-analyze an iOS IPA: unzip, grep the app binary strings for secrets,
    dump Info.plist, and list linked frameworks. iOS dynamic analysis is not
    supported (requires a jailbroken device).

    Args:
        ipa_path: path to the .ipa inside the container.
    """
    return mobile.ios_static(ipa_path)


# ============================================================================
# SERVER STARTUP
# ============================================================================


def main():
    """Run the MCP server."""
    # Print startup info
    print("=" * 60)
    print("Batitong MCP Server")
    print("=" * 60)
    print(f"Container: {docker_client.container_name}")
    print(f"Default timeout: {docker_client.default_timeout}s")
    print()

    # Perform initial health check
    print("Performing initial health check...")
    health = health_checker.check()
    print(f"Status: {'[OK] Healthy' if health.healthy else '[!] Unhealthy'}")
    print(f"Message: {health.message}")
    print()

    if not health.healthy:
        print("[WARNING] Some tools are not available. Check health status.")
        print()

    print("Available MCP Tools (36 total):")
    print()
    print("  Health & Diagnostics (3):")
    print("    - health_check()      : Full system health check")
    print("    - check_tool()        : Check specific tool availability")
    print("    - diagnose()          : Comprehensive diagnostics")
    print()
    print("  Generic Executor (2):")
    print("    - execute_command()   : Run any whitelisted security tool")
    print("    - list_allowed_tools(): List all available tools (30+)")
    print()
    print("  Workflow Discovery (2):")
    print("    - list_workflows()    : List all available workflows")
    print("    - run_workflow()      : Execute a workflow by name")
    print()
    print("  Dashboard Export (14):")
    print("    - dashboard_init_campaign()    : Init live campaign")
    print("    - dashboard_push_finding()     : Push vuln in real-time")
    print("    - dashboard_push_infra_node()  : Push infra node in real-time")
    print("    - dashboard_finalize_campaign(): Finalize + write report")
    print("    - dashboard_get_target_intel() : Cross-run memory seed (breadth)")
    print("    - dashboard_coverage_check()   : Breadth+depth completeness gate")
    print("    - dashboard_save_artifact()    : Persist screenshot/extraction evidence")
    print("    - dashboard_record_lesson()    : Learn: record evidence-backed lesson")
    print("    - dashboard_get_lessons()      : Recall lessons for a domain/tech")
    print("    - dashboard_synthesize_skills(): Grow skills from validated lessons")
    print("    - dashboard_get_focus_knowledge(): Re-use learned skills+lessons for a focus")
    print("    - dashboard_consult()          : Mixture-of-Agents adjudication (MoA)")
    print("    - dashboard_record_access()    : Record obtained foothold (chain state)")
    print("    - dashboard_get_access()       : Read footholds to chain end-to-end")
    print()
    print("  Mobile Offsec (14):")
    print("    - mobile_list_devices()   : List ADB devices + root/frida status")
    print("    - mobile_device_info()    : getprop device properties")
    print("    - mobile_static_analysis(): jadx decompile + secret/URL grep")
    print("    - mobile_install_apk()    : adb install APK")
    print("    - mobile_root_check()     : Check root (uid=0)")
    print("    - mobile_root_device()    : Attempt root (AVD/Magisk)")
    print("    - mobile_setup_frida()    : Provision + launch frida-server")
    print("    - mobile_run_frida_script(): Inject Frida JS")
    print("    - mobile_ssl_unpin()      : objection SSL unpinning")
    print("    - mobile_setup_proxy()    : mitmdump traffic capture")
    print("    - mobile_teardown_proxy() : Remove proxy + stop mitmdump")
    print("    - mobile_dump_traffic()   : Read captured flows")
    print("    - mobile_capture_logcat() : adb logcat")
    print("    - mobile_pull_app_data()  : SharedPreferences + files")
    print("    - mobile_ios_static()     : IPA static triage")
    print()
    print(f"  Discovered Workflows ({len(workflow_registry.workflows)}):")
    for wf_name in sorted(workflow_registry.workflows.keys()):
        wf_meta = workflow_registry.workflow_metadata[wf_name]
        print(f"    - {wf_name}: {wf_meta['description']}")
    print()
    print("Architecture: Executor + Dynamic Workflow Registry")
    print("=" * 60)

    # Run the server
    mcp.run()


if __name__ == "__main__":
    main()