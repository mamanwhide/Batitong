---
name: firmware-iot
description: Firmware, embedded, and IoT/OT offensive assessment for AUTHORIZED engagements — firmware acquisition (vendor download, OTA capture, on-chip dump via SPI/eMMC/JTAG/SWD, UART root shell), extraction & carving (binwalk, ubi_reader, jefferson, sasquatch, dumpifs), filesystem analysis (SquashFS/JFFS2/UBIFS/CramFS), hardcoded secret & credential mining, config/backdoor discovery, cryptographic key/cert extraction, binary triage handoff, emulation (qemu-user/-system, FirmAE/Firmadyne, Renode), hardware interfaces (UART pinout+baud, JTAG/SWD enumeration, SPI/I2C flash read with flashrom/Bus Pirate), and IoT protocol/service attack surface (Telnet/SSH default creds, UPnP, mDNS, CoAP, MQTT, Modbus/BACnet OT awareness). Use when the target is an IoT device, router, camera, embedded appliance, medical/OT device, or a firmware image is in scope.
sources: HackTricks, OWASP-FSTM, IoT-methodology
report_count: 0
---

## When to use & scope
Target is an embedded device or firmware blob (router/AP, IP camera, SOHO NAS, smart-home hub, PLC/HMI, medical/OT appliance). OT/ICS and physical/hardware access require EXPLICIT scope — a device you can brick or a live OT process is high-risk. Never touch production OT without written sign-off and a safety plan. Follow OWASP FSTM (Firmware Security Testing Methodology).

## Phase 1 — Acquire firmware
- **Easiest**: vendor download / support portal / GPL source drop; capture OTA update over the network (MITM the update endpoint).
- **On-device**: UART console (often drops to a root/bootloader shell), then `dd`/`nanddump` the flash; or read the SPI/eMMC/NAND chip directly with **flashrom** + a CH341A/Bus Pirate/Shikra clip, or via **JTAG/SWD** (OpenOCD). Desolder + reader for locked chips.
- Verify: `binwalk -E fw.bin` (entropy) — flat-high = encrypted/packed (find the decryption in the bootloader/updater, or dump post-decryption from RAM).

## Phase 2 — Extract & mount the filesystem
```bash
binwalk -Me fw.bin                 # recursive extract (squashfs/jffs2/ubi/cpio/kernel)
unblob fw.bin -o out/              # modern extractor (handles many container formats)
# format-specific if binwalk misses it:
sasquatch fs.squashfs              # patched unsquashfs for vendor-tweaked SquashFS
jefferson rootfs.jffs2 -d out       # JFFS2
ubireader_extract_files img.ubi     # UBIFS
```
You now have the rootfs (BusyBox userland). Note kernel version, arch (ARM/MIPS/etc.), and libc.

## Phase 3 — Static analysis of the rootfs
- **Credentials**: `/etc/passwd`+`/etc/shadow` (crack with `password-cracking`), `/etc/config`, hardcoded creds in web UI CGIs and init scripts. Grep for `password`, `admin`, `root`, `token`, private keys.
- **Keys/certs**: `find . -name "*.pem" -o -name "*.key" -o -name "*.crt"`; extract firmware-signing keys, TLS server keys (device-wide key reuse = mass compromise), API keys.
- **Web/CGI**: `www/`, `cgi-bin/`, `.lua`/`.php`/compiled CGIs → command injection, auth bypass, path traversal (analyze binaries with `reverse-engineering`, hand memory bugs to `binary-exploitation`).
- **Backdoors / debug**: hidden accounts, magic-value auth, telnetd auto-start, `dropbear` with baked keys, undocumented services.
- **Update mechanism**: unsigned/weak-signed firmware updates → persistent implant path (report, don't weaponize beyond PoC).
- Automate: **EMBA** / **FACT** for a full static firmware audit + CVE/SBOM mapping.

## Phase 4 — Emulation & dynamic analysis
```bash
# user-mode: run a single binary under the right arch
qemu-mipsel-static -L ./ ./bin/httpd
# system-mode / full device: FirmAE (fork of Firmadyne) auto-emulates routers
./run.sh -r <brand> fw.bin          # FirmAE → network stack + web UI reachable → fuzz/attack live
```
Then attack the emulated web UI / services as a normal network target (`network-services`, `web-*` skills): default creds, auth bypass, command injection in CGI params, CSRF, SSRF to internal.

## Phase 5 — Hardware & live-device interfaces
- **UART**: identify TX/RX/GND with a logic analyzer; common bauds 115200/57600 → `screen /dev/ttyUSB0 115200` → console/bootloader (interrupt U-Boot for `printenv`/`setenv bootargs single`).
- **JTAG/SWD**: `JTAGulator`/OpenOCD to find the TAP → halt CPU, dump flash/RAM, patch.
- **SPI/I2C flash**: flashrom read/write; sniff I2C/SPI with a logic analyzer for secrets in transit.
- **Glitching** (advanced, authorized): voltage/clock fault injection to bypass secure boot — only with hardware scope.

## Phase 6 — IoT network/protocol surface
Default/weak creds on Telnet/SSH/web; UPnP + mDNS/SSDP exposure; CoAP/MQTT (unauth broker subscribe/publish, topic ACL bypass); BLE (see `wireless-attacks`); OT protocols **Modbus/DNP3/BACnet/S7** (read/write coils/registers) — OT is fragile, read-only unless explicitly authorized.

## Proof discipline
Deliver: extracted secret/key/credential with its file path, emulated-or-live exploitation PoC (command injection output, auth bypass, key reuse across devices), and the acquisition method. For OT/medical, prioritize safety and report at the lowest-impact proof level. Map findings to CVEs/SBOM where possible.

## References
- OWASP FSTM; HackTricks: hardware-hacking (UART/JTAG/SPI/I2C), radio; EMBA/FACT; FirmAE/Firmadyne.
- Tooling: binwalk/unblob, sasquatch/jefferson/ubi_reader, flashrom, OpenOCD, qemu, EMBA, FACT, JTAGulator, Bus Pirate.
