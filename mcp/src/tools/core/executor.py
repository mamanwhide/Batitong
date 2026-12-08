import shlex
from typing import Optional, Dict, List
from src.docker_client import BatitongDockerClient
from src.models.common import ToolOutput, ExecutionResult


class GenericExecutor:
    """
    Generic command executor for running any tool in the Batitong toolbox.
    Provides validation, sanitization, and safe execution of arbitrary commands.
    """

    def __init__(self, docker_client: BatitongDockerClient):
        self.docker_client = docker_client

        # Whitelist of allowed tools (for security)
        self.allowed_tools = {
            # Port scanners
            "naabu",
            "masscan",
            # Web tools
            "httpx",
            "nuclei",
            "ffuf",
            "dirb",
            "wafw00f",
            "sqlmap",
            "arjun",
            "finalrecon",
            "lightpanda",
            "bash",
            "cat",
            "chmod",
            "node",
            "npm",
            "npx",
            "vulnx",
	        "hydra",
            "whatweb",
            "cmseek",
            "wpscan",
            # Recon
            "subfinder",
            "waybackurls",
            "katana",
            # DNS
            "dig",
            "nslookup",
            # Network
            "curl",
            "wget",
            "ping",
            # AD/Windows
            "netexec",
            "crackmapexec",
            "bloodhound-python",
            "ldapsearch",
            "hashcat",
            "Get-GPPPassword.py",
            "GetADComputers.py",
            "GetADUsers.py",
            "GetLAPSPassword.py",
            "GetNPUsers.py",
            "GetUserSPNs.py",
            "ldapdomaindump",
            "smbclient.py",
            "smbexec.py",
	    "smbserver.py",
	    "findDelegation.py",
            "addcomputer.py",
	    "exchanger.py",
	    "raiseChild.py",
	    "rdp_check.py",
	    "registry-read.py",
	    "regsecrets.py",
	    "rpcdump.py",
	    "rpcmap.py",
	    "ticketConverter.py",
	    "ticketer.py",
	    "tstool.py",
	    "owneredit.py",
	    "ping.py",
	    "psexec.py",
	    "sambaPipe.py",
	    "samedit.py",
	    "samrdump.py",
	    "sniff.py",
	    "sniffer.py",
	    "secretsdump.py",
	    "snmpwalk",
	    "dcomexec.py",
	    "dpapi.py",
	    "filetime.py",
	    "getArch.py",
	    "getPac.py",
	    "getST.py",
	    "getTGT.py",
	    "goldenPac.py",
	    "jp.py",
	    "keylistattack.py",
	    "lookupsid.py",
	    "mimikatz.py",
	    "minikerberos-asreproast",
	    "minikerberos-ccache2kirbi",
	    "minikerberos-ccacheedit",
	    "minikerberos-ccacheroast",
	    "minikerberos-cve202233647",
	    "minikerberos-cve202233679",
	    "minikerberos-getNTPKInit",
	    "minikerberos-getS4U2proxy",
	    "minikerberos-getS4U2self",
	    "minikerberos-getTGS",
	    "minikerberos-getTGT",
	    "minikerberos-kerb23hashdecrypt",
	    "minikerberos-kerberoast",
	    "minikerberos-keylist",
	    "minikerberos-kirbi2ccache",
	    "minikerberos-pw",
	    "mqtt_check.py",
	    "mssqlclient.py",
	    "mssqlinstance.py",
	    "wmiexec.py",
	    "wmipersist.py",
	    "wmiquery.py",
	    "changepasswd.py",
	    "badsuccessor.py",
	    "net.py",
	    "netview.py",
	    "ntfs-read.py",
	    "ntmlrelayx.py",
            # Kubernetes
            "kubectl",
            "kubeletctl",
            "kubescape",
            # Mobile Offsec — Android
            "adb",
            "fastboot",
            "frida",
            "frida-ps",
            "frida-trace",
            "frida-ls-devices",
            "frida-kill",
            "objection",
            "jadx",
            "jadx-gui",
            "apktool",
            "aapt",
            "aapt2",
            "apksigner",
            "zipalign",
            "d2j-dex2jar",
            "dex2jar",
            "apkleaks",
            "apkid",
            "mitmproxy",
            "mitmdump",
            "mitmweb",
            "scrcpy",
            "xz",
            "gunzip",
            # Mobile Offsec — iOS (static)
            "plutil",
            "otool",
            "class-dump",
            "lipo",
            "strings",
            # ---- Binary analysis / reverse engineering ----
            "file",
            "python3",
            "python",
            "gdb",
            "gdb-multiarch",
            "nm",
            "objdump",
            "objcopy",
            "llvm-objcopy",
            "llvm-readelf",
            "readelf",
            "ldd",
            "ltrace",
            "strace",
            "xxd",
            "hexdump",
            "nasm",
            "patchelf",
            "radare2",
            "r2",
            "rabin2",
            "radiff2",
            "rax2",
            "rizin",
            "rz-bin",
            "ghidra",
            "analyzeHeadless",
            "capa",
            "yara",
            "upx",
            "foremost",
            "binwalk",
            "unblob",
            "die",
            "detect-it-easy",
            # ---- Binary exploitation (pwn) ----
            "checksec",
            "ROPgadget",
            "ropgadget",
            "ropper",
            "one_gadget",
            "pwn",
            "cyclic",
            # ---- Password / hash cracking ----
            "john",
            "hashid",
            "name-that-hash",
            "nth",
            "haiti",
            "zip2john",
            "rar2john",
            "office2john",
            "pdf2john",
            "keepass2john",
            "ssh2john",
            "bitwarden2john",
            "cewl",
            "hcxdumptool",
            "hcxpcapngtool",
            "hcxtools",
            # ---- Network / service ----
            "nmap",
            "rustscan",
            "tcpdump",
            "tshark",
            "socat",
            "nc",
            "ncat",
            "openssl",
            # ---- Firmware / IoT ----
            "sasquatch",
            "jefferson",
            "ubireader_extract_files",
            "ubidump",
            "flashrom",
            "openocd",
            "qemu-user-static",
            "qemu-arm-static",
            "qemu-armeb-static",
            "qemu-mips-static",
            "qemu-mipsel-static",
            "qemu-aarch64-static",
            "mkimage",
            "dumpimage",
            "nanddump",
            # ---- Container / sandbox breakout ----
            "docker",
            "nsenter",
            "unshare",
            "capsh",
            "mount",
            "chroot",
            "amicontained",
            "deepce",
            "deepce.sh",
            "cdk",
            # ---- Wireless / RF (require passthrough hardware at runtime) ----
            "aircrack-ng",
            "airmon-ng",
            "airodump-ng",
            "aireplay-ng",
            "reaver",
            "bully",
            "pixiewps",
            "wash",
            "bettercap",
            "bluetoothctl",
            "hcitool",
            "gatttool",
            "mfoc",
            "mfcuk",
            "asleap",
            # Misc
            "jq",
            "grep",
            "awk",
            "sed",
	    "zip",
	    "unzip",
            "tar",
            "gzip",
            "base64",
            "find",
            "ls",
            "head",
            "tail",
            "wc",
            "sort",
            "uniq",
            "timeout",
            "rm",
        }

        # Dangerous commands to block
        self.blocked_patterns = [
            "rm -rf / ",
            "rm -rf /*",
            "rm -rf ~",
            "dd if=",
            "mkfs",
            ":(){ :|:& };:",  # Fork bomb
            "> /dev/sda",
        ]

    def validate_command(self, command: str) -> tuple[bool, Optional[str]]:
        """
        Validate a command for safety.

        Args:
            command: Command to validate

        Returns:
            Tuple of (is_valid, error_message)
        """
        # Check for blocked patterns
        for pattern in self.blocked_patterns:
            if pattern in command:
                return False, f"Blocked pattern detected: {pattern}"
        if command.strip() == "rm -rf /":
            return False, "Blocked pattern detected: rm -rf /"
        if "rm -rf" in command:
            import re as _re
            for m in _re.finditer(r"rm\s+-rf\s+([^\s;&|]+)", command):
                tgt = m.group(1).strip("'\"")
                if not tgt.startswith(("/tmp/", "/opt/batitong/out/")):
                    return False, f"Blocked rm -rf outside /tmp or /opt/batitong/out: {tgt}"

        # Extract first word (tool name)
        try:
            parts = shlex.split(command)
            if not parts:
                return False, "Empty command"

            tool_name = parts[0].split("/")[-1]  # Handle paths

            # Check if tool is allowed
            if tool_name not in self.allowed_tools:
                return (
                    False,
                    f"Tool '{tool_name}' not in allowed list. Allowed tools: {', '.join(sorted(self.allowed_tools))}",
                )

        except ValueError as e:
            return False, f"Command parsing error: {e}"

        return True, None

    def execute(
        self,
        command: str,
        timeout: Optional[int] = None,
        workdir: Optional[str] = None,
        environment: Optional[Dict[str, str]] = None,
        skip_validation: bool = False,
        session_id: Optional[str] = None,
    ) -> ToolOutput:
        """
        Execute a generic command in the toolbox.

        Args:
            command: Command to execute
            timeout: Timeout in seconds
            workdir: Working directory
            environment: Environment variables
            skip_validation: Skip command validation (use with caution!)

        Returns:
            ToolOutput with execution results
        """
        # Validate command
        if not skip_validation:
            is_valid, error_msg = self.validate_command(command)
            if not is_valid:
                return ToolOutput(
                    tool_name="generic_executor",
                    raw_output="",
                    parsed_data={"error": error_msg},
                    execution_result=ExecutionResult(
                        status="failed",
                        stderr=error_msg or "",
                        exit_code=1,
                    ),
                )

        # Execute command in Docker
        result = self.docker_client.execute_command(
            command=command,
            timeout=timeout or 300,
            workdir=workdir,
            environment=environment,
            session_id=session_id,
        )

        # Extract tool name
        try:
            tool_name = shlex.split(command)[0].split("/")[-1]
        except Exception:
            tool_name = "unknown"

        return ToolOutput(
            tool_name=tool_name,
            raw_output=result.stdout,
            parsed_data={
                "command": command,
                "exit_code": result.exit_code,
            },
            execution_result=result,
        )

    def execute_script(
        self,
        script_content: str,
        script_name: str = "script.sh",
        timeout: Optional[int] = None,
    ) -> ToolOutput:
        """
        Execute a bash script in the toolbox.

        Args:
            script_content: Content of the script
            script_name: Name for the script file
            timeout: Timeout in seconds

        Returns:
            ToolOutput with execution results
        """
        # Sanitize the script filename to a safe basename so it can never break
        # out of the `cat > /tmp/<name>` redirect / `bash /tmp/<name>` command
        # (e.g. a name containing spaces, `;`, `/` or `..`). The script CONTENT
        # is intentionally arbitrary — only the on-disk name is constrained.
        import os as _os
        import re as _re

        safe_name = _os.path.basename(str(script_name or "").strip()) or "script.sh"
        safe_name = _re.sub(r"[^A-Za-z0-9._-]", "_", safe_name).strip(".") or "script.sh"

        # Write script to temp file
        script_path = f"/tmp/{safe_name}"
        write_cmd = f"cat > {script_path} << 'EOF'\n{script_content}\nEOF"
        write_result = self.docker_client.execute_command(write_cmd, timeout=30)

        if not write_result.success:
            return ToolOutput(
                tool_name="script_executor",
                raw_output="",
                parsed_data={"error": "Failed to write script"},
                execution_result=write_result,
            )

        # Make executable
        chmod_cmd = f"chmod +x {script_path}"
        self.docker_client.execute_command(chmod_cmd, timeout=10)

        # Execute script
        exec_cmd = f"bash {script_path}"
        result = self.docker_client.execute_command(exec_cmd, timeout=timeout or 600)

        return ToolOutput(
            tool_name="script_executor",
            raw_output=result.stdout,
            parsed_data={"script_name": script_name, "script_path": script_path},
            execution_result=result,
        )

    def add_allowed_tool(self, tool_name: str):
        """Add a tool to the allowed list."""
        self.allowed_tools.add(tool_name)

    def remove_allowed_tool(self, tool_name: str):
        """Remove a tool from the allowed list."""
        self.allowed_tools.discard(tool_name)

    def list_allowed_tools(self) -> List[str]:
        """Get list of allowed tools."""
        return sorted(self.allowed_tools)
