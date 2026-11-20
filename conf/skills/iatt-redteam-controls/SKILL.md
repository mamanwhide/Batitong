---
name: iatt-redteam-controls
description: "Use when reviewing red-team lifecycle evidence, Windows/Linux privilege boundaries, security telemetry, segmentation, pivoting or C2 management controls with IATT; assessment and detection review only."
sources: https://swisskyrepo.github.io/InternalAllTheThings/
---

# Red-team lifecycle, host boundaries and C2 control review

Apply the [parent contract](../internal-all-the-things/SKILL.md). These are original assessment and detection
workflows, not deployment, persistence, credential-theft or defense-bypass recipes.
Read selected leaves only; category availability is recorded in [coverage](../internal-all-the-things/references/coverage.json).
Selected access/escalation/defenses/pivoting/Mythic articles were read 2026-09-09.

## Lifecycle and initial access

Owner: `redteam`; `infrastructure` for host configuration review. Source:
[Initial Access](https://swisskyrepo.github.io/InternalAllTheThings/redteam/access/initial-access/).

Create an engagement ledger: objective, approved endpoint/identity, activity, operator,
start/end window, emergency contact, evidence location and cleanup owner. Represent
delivery → user interaction → process execution → identity → resource access as
separate claims. Each edge needs independent evidence; a delivered attachment is not
execution, and execution is not elevated access or objective achievement.

The source discusses archives/disk images, document/file handlers, delivery chains and
code signing. Review approved gateway policy and sanitized telemetry for provenance,
attachment/container inspection, file associations, publisher trust and process
parentage. Record OS/build, Office/handler version, required user action and effective
policy. A valid signature proves neither safety nor execution; supported archive
formats vary by Windows build. Do not generate/send lures, contact employees or import
payloads through this reference workflow. A non-executable canary attachment can test
an approved gateway rule; it cannot establish protection against every execution path.

## Host privilege-escalation assessment

Owner: `infrastructure`; skill `privilege-escalation` for applicable scoped context.
Sources: [Linux](https://swisskyrepo.github.io/InternalAllTheThings/redteam/escalation/linux-privilege-escalation/),
[Windows](https://swisskyrepo.github.io/InternalAllTheThings/redteam/escalation/windows-privilege-escalation/).

| Platform | Read-only review | Complete prerequisite before raising impact |
|---|---|---|
| Linux | Effective IDs/groups, sudo rules, SUID/capabilities, cron/systemd ownership, privileged library paths | Principal can influence an artifact actually consumed by a higher-privilege context |
| Linux services | NFS exports, root-squash settings, daemon groups, namespaces and mount options | Approved client reachability plus export authorization and relevant file permissions |
| Windows | Effective token, service/task ACLs, executable ownership, search paths and installer policy | Writable dependency plus applicable privileged execution and trigger, not a path string alone |
| Windows drivers | Driver signature/version, load policy, installed build and patch state | Vulnerable code path is present and applicable; inventory-only CVE match is a candidate |

For each lead capture principal → permitted operation → object → privileged consumer
→ unmet condition. Prefer owner-provided ACL/configuration snapshots; do not modify
services, scheduled tasks, privileged files or credentials. If a lab reproduction is
approved, use a disposable fixture and retain before/after identity evidence without
system-wide changes. Configuration risk and demonstrated elevation remain distinct.

Kernel version ranges ignore vendor backports; compare package/advisory status.
Deprecated Windows tools and narrow historical builds are not current validators.
Remediation should remove the specific writable/delegated boundary, patch the applicable
component or constrain the privileged service—not simply delete a suspicious binary.

## Evasion topics as control coverage, not bypass instructions

Owner: `redteam` with `observability` for telemetry; skill `opsec-stealth` only within
its authorized remit. Source:
[Windows Defenses](https://swisskyrepo.github.io/InternalAllTheThings/redteam/evasion/windows-defenses/).

Assess application control (audit versus enforced), ASR/Defender health, PowerShell
logging, AMSI integration, ETW collection, JEA, credential protection and firewall
policy. Record OS edition/build, management authority, supported runtime and effective
policy, then correlate with an approved benign test event and its ingestion result.
For Linux, review existing audit/service health, process/network telemetry and owner
policy; Linux-specific IATT evasion leaves remain follow-up references, not reviewed
procedures in this module.

Distinguish configured, running, enforcing, collected and alerted. A registry flag or
missing alert alone proves none of the others. Missing telemetry may be filtering,
forwarder failure, clock skew or an unmatched rule; record uncertainty and test the
pipeline separately. Execution policy is not a security boundary. Application control
and Application Guard are different controls; verify upstream terminology with current
vendor documentation. Never disable logging/security controls, erase logs, unhook
processes or generate bypass payloads as a result of loading this resource.

Return a control matrix: threat behavior → preventive control → expected event →
collection path → actual result → gap owner. Stop on loss of monitoring or uncertain
endpoint ownership. Recommend enforcement/visibility corrections, not stealth tuning.

## Pivoting and segmentation

Owner: `lateral-movement`, with `infrastructure` for topology. Skill: `network-services`.
Sources: [Techniques](https://swisskyrepo.github.io/InternalAllTheThings/redteam/pivoting/network-pivoting-techniques/),
[Tools](https://swisskyrepo.github.io/InternalAllTheThings/redteam/pivoting/network-pivoting-tools/).

Build a matrix of approved source vantage point, destination, protocol/port, DNS path,
identity, expected policy and actual result. Distinguish application proxy, TCP port
forwarding and routed/TUN access: they differ in DNS, UDP, ICMP and application support.
SOCKS protocol features are not guarantees about a particular client. Proxychains does
not transparently cover every executable; original Ligolo and Ligolo-ng are distinct.

Validate in increasing evidence stages: configured route → resolved name → transport
connection → expected application → authorized canary operation. A tunnel or socket
alone does not prove lateral access. A denial may be routing, name resolution, firewall
or application authorization; isolate the layer rather than asserting all are bypassed.

Review supplied topology and existing logs first. Tunnel creation, route changes and
remote authentication require separate explicit authorization and are not performed
by this resource. Never expand exact-host scope to a subnet. Any approved lab proposal
must define loopback/listen exposure, endpoint authentication, destination allowlist,
time bound and teardown verification. Recommend segmentation at the demonstrated gap.

## Command and control

Owner: `redteam` for planning, `observability` for control evidence. No C2 deployment
agent is registered by this resource. Selected source:
[Mythic](https://swisskyrepo.github.io/InternalAllTheThings/command-control/mythic/).
[Cobalt Strike](https://swisskyrepo.github.io/InternalAllTheThings/command-control/cobalt-strike/)
and [Metasploit](https://swisskyrepo.github.io/InternalAllTheThings/command-control/metasploit/)
are navigation references; their procedures were not independently reviewed here.

Inventory platform/core version, agent component, communication profile, endpoint OS,
operator roles, management plane, certificate/key owner and retention configuration.
Mythic core, agents and profiles have independent compatibility requirements; an
installed component does not prove a session exists. Distinguish management UI access,
endpoint traffic and task execution in the evidence ledger.

Review management-plane isolation, operator authentication, RBAC, TLS validation,
audit coverage, destination restrictions and teardown records. A self-signed certificate
or periodic HTTPS traffic alone does not establish malicious C2. Correlate process,
DNS/proxy/firewall records and approved exercise IDs; preserve uncertainty when a
sensor lacks visibility. Use synthetic log fixtures or benign approved canary events
for detection testing, not beacons, listeners, obfuscation or covert channels.

Handoff includes expected versus observed control coverage, collection gaps, false
positive controls and cleanup verification. These textual instructions do not enforce
runtime scope, prevent arbitrary tool execution or install a C2 framework.