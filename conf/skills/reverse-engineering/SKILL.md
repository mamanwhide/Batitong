---
name: reverse-engineering
description: Native/binary reverse engineering and safe malware triage for AUTHORIZED analysis — ELF/PE/Mach-O structure, static disassembly/decompilation (Ghidra, radare2/rizin, IDA, Binary Ninja, objdump), dynamic tracing (gdb+pwndbg/GEF, ltrace/strace, x64dbg, Frida), packer/obfuscation detection & unpacking (UPX, custom loaders, entropy), anti-debug/anti-VM/anti-disasm defeat, string/crypto-constant identification (FLIRT/YARA/capa), import/syscall analysis, control-flow recovery, firmware/blob carving handoff, and IOC extraction. Covers detonation-safety (isolated VM/network, snapshotting) for suspected malware. Use to understand a binary before exploiting it, to recover an algorithm/secret/protocol, to triage a suspicious sample, or when static source is unavailable.
sources: HackTricks, RE-methodology
report_count: 0
---

## When to use
- You have a binary but no source and need to understand logic, find a vuln, recover a secret/algorithm/protocol, or triage a suspicious sample.
- Feeds `binary-exploitation` (find the bug), `firmware-iot` (carved binaries), `android-offsec` (native `.so`), and malware-triage requests.

SAFETY: treat any suspected-malicious sample as live. Analyze only in an ISOLATED, snapshotted VM with no production network. Never execute unknown samples on the toolbox host or a shared network. Static-first; detonate only in a sandbox with monitoring.

## Phase 0 — Identify & classify
```bash
file sample ; xxd sample | head          # magic, arch, format
sha256sum sample                          # IOC + VT/koodous hash lookup (hash only if sensitive)
capa sample                               # capabilities (ATT&CK-mapped) from static analysis
die sample  # or 'detect-it-easy'          # compiler/packer/linker fingerprint
binwalk -E sample                         # entropy → high+flat = packed/encrypted
```
Packed? (high entropy, few imports, `UPX!` strings): `upx -d`, or dump-from-memory after the unpacking stub runs (OEP breakpoint) then rebuild imports.

## Phase 1 — Static analysis
- **Headers/imports**: `readelf -a` / `rabin2 -I -i -z sample` / PE `pe-parse`, `dumpbin`. Imports reveal intent (WinInet/socket → C2; CryptoAPI → ransomware/crypto; `ptrace`/`IsDebuggerPresent` → anti-debug).
- **Strings & constants**: `strings -a`, `rabin2 -zz`; look for URLs, mutexes, registry keys, crypto S-boxes (AES/RC4/DES), base64/xor loops. `yara` rules + FLIRT/Lumina/`capa` to name library functions.
- **Decompile**: Ghidra (headless `analyzeHeadless` for automation), radare2/rizin (`aaa; pdf @ main; afl`), IDA/Binary Ninja. Rename/annotate; recover structs; follow user-input → sink for bug hunting.
```bash
r2 -A sample -qc 'afl~main; pdf @ main'
# Ghidra headless (scriptable, no GUI):
analyzeHeadless /tmp/proj proj -import sample -postScript Decompile.java
```

## Phase 2 — Dynamic analysis (instrumented)
- **Linux**: `ltrace`/`strace -f` (lib/syscall trace), `gdb` + pwndbg/GEF (breakpoints, `heap`, `vmmap`, `telescope`), Frida for userland hooking of stripped functions.
- **Windows**: x64dbg/WinDbg, API Monitor, ProcMon/Procmon + Wireshark for behavior; Frida/`frida-trace -i "Crypt*"`.
- **Behavioral sandbox** (isolated): CAPE/Cuckoo/any.run-style — capture file/registry/network/process telemetry → IOCs.
- Frida quick hook to observe args/return of a stripped function:
```javascript
Interceptor.attach(Module.getExportByName(null, 'strcmp'), {
  onEnter(a){ console.log('strcmp', a[0].readCString(), a[1].readCString()); }
});
```

## Phase 3 — Defeat anti-analysis
- **Anti-debug**: `IsDebuggerPresent`, `PEB.BeingDebugged`, `ptrace(PT_DENY_ATTACH)`, timing (`rdtsc`), int3 scan → patch/NOP the check or hook the API to lie.
- **Anti-VM/sandbox**: CPUID hypervisor bit, MAC OUI, disk/registry artifacts, sleep-skips → patch or use a hardened VM.
- **Anti-disasm**: junk bytes, opaque predicates, control-flow flattening → use emulation (Unicorn/`emulateForModule`), or dynamic tracing to recover real flow.
- **Obfuscation/VM-protect**: deobfuscate with symbolic/concolic execution (angr, Triton) for constraint-solving and string decryption.

## Phase 4 — Extract the answer
- Recovered algorithm/protocol → reimplement to generate valid inputs (keygen/protocol client) for authorized testing.
- Vulnerability → hand to `binary-exploitation`.
- Malware → produce IOCs (hashes, C2 domains/IPs, mutexes, persistence keys), ATT&CK mapping, and a YARA rule for detection.

## Proof / deliverable
Annotated decompilation of the key routine, the recovered logic/secret/protocol, dynamic trace evidence, and (for malware) IOCs + YARA + ATT&CK mapping. Keep everything reproducible.

## References
- HackTricks: reversing (tools, common-api-used-in-malware, anti-debug), radare2/Ghidra guides.
- Tooling: Ghidra, radare2/rizin, IDA/Binary Ninja, gdb+pwndbg/GEF, x64dbg/WinDbg, Frida, capa, YARA, angr/Triton/Unicorn, binwalk, UPX, die/detect-it-easy.
