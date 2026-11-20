---
name: iatt-directory-review
description: "Use when reviewing Active Directory ACL/ACE permissions, AD CS certificate templates, ESC1–ESC15 control prerequisites, PKI custody, directory authorization graphs or scoped network discovery evidence with IATT."
sources: https://swisskyrepo.github.io/InternalAllTheThings/
---

# Active Directory and discovery evidence

Apply the [parent contract](../internal-all-the-things/SKILL.md). Original synthesis from ACL/ACE, ESC index,
ESC1 and Network Discovery articles read 2026-09-09; no directory mutations or network
tests were performed. Subsequently, all non-fenced prose, lists and tables from the
18 certificate-service pages were read at revision
`203bb0c0b290bf7c9158c32d43523b8d66f292c1`: overview, ESC catalog, ESC01–ESC15 and
Golden Certificate. Code blocks, linked research and vendor claims were not validated.
Other AD/cheatsheet links remain follow-up references.

## Directory authorization graph

Owner: `active-directory` (configured ID; prompt file is named `ad.md`). For certificate
services use `pki-adcs`. Skills: `active-directory`, `network-services`.
Source: [ACL/ACE](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adds-acl-ace/).

Start with approved forest/domain, DC identity/build, test principal and directory
snapshot provenance. An external engagement does not authorize internal LDAP, trust
traversal or credential collection. Prefer operator-supplied directory/ACL exports.

Build principal → nested group → effective permission → object/property → sensitive
operation. Preserve object class, inherited versus explicit ACE, deny precedence,
inheritance protection and relevant extended-right/property identifiers. An edge
in BloodHound or an ACL scanner is a hypothesis until those conditions are established.

| Surface | Questions to answer | Do not infer |
|---|---|---|
| Ownership/DACL | Who can modify which object's effective ACL, with what restrictions? | Every write permission grants every extended right |
| User/group/computer | Which properties or membership operations are writable? | `GenericWrite` universally permits password reset |
| OU/GPO | Which objects receive inheritance or policy, and which are protected? | Writable OU automatically controls every descendant |
| Managed credentials | Legacy LAPS versus Windows LAPS, access/encryption policy, gMSA read rights | Presence of an attribute is access to the secret |
| Trust/delegation | Trust direction/type, selective authentication, delegation scope, service identity | Same forest/trust edge automatically grants target authorization |

`adminCount` is not a complete effective-permission or current-privilege verdict.
Record sensitive rights as configuration findings unless a permitted canary proves a
boundary violation. Do not reset passwords, change membership/DACLs, read managed
passwords, enroll credentials or perform relay/coercion in this reference workflow.
Remediate the specific delegation/inheritance path, not every group in the graph.

## AD CS

Sources: [ESC catalog](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc/)
and [ESC1](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc01/).
The catalog is navigation; the expanded matrix below distinguishes the individual
control families rather than treating a catalog entry as a validated vulnerability.

Review template publication, enrollment ACLs, intended usage/EKUs, subject/SAN supply,
approval/signature requirements, CA permissions, trust and current mapping policy.
An ESC1 candidate needs a combination of permissive enrollment, authentication-capable
usage and identity selection without sufficient issuance restrictions—not one flag.
Separate template permissions from CA permissions, certificate issuance from successful
authentication, and authentication from effective access to a resource.

Record CA/DC patch levels, certificate binding/enforcement policy and template revision.
Historical certificate-mapping assumptions can change with strong-binding enforcement.
Do not claim that every ESC class works on every patched deployment. Kerberos,
SCCM/WSUS and trust topics still require their own source/prerequisite review before
use; the certificate review does not validate those separate workflows.

Default proof is sanitized configuration plus a precise missing control. If an owner
separately authorizes a lab canary certificate test, record issuance and authentication
as different outcomes, with expiry/revocation cleanup owned by the administrator.
Password reset does not revoke an issued certificate. Never retain private keys in
prompts, findings or reports. Recommend least-privilege enrollment, restricted identity
supply, appropriate approval/mapping and supported patch levels.

## Expanded certificate control matrix

Use administrator-supplied configuration exports; no credential enrollment, relay,
attribute modification, private-key extraction or impersonation is prescribed here.
For each row record effective principal, object, policy revision, CA/DC build, collection
time and an expected-denied control. Issuance, authentication and resource authorization
are separate outcomes. An error string does not uniquely identify a missing prerequisite.

| Sources | Review and prerequisite evidence | Acceptance / remediation focus |
|---|---|---|
| [Service overview](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-certificate-services/), [ESC1](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc01/), [ESC2](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc02/) | Published templates, effective enrollment rights, subject sources, EKUs/application policies, approval and required directory attributes. Separate broad usage from requester identity control; the short ESC2 article is not a complete prerequisite definition. | Restricted enrollment and identity supply, purpose-specific templates, issuance authorization. Verify DNS/mail constraints and mapping with current vendor guidance instead of assuming every computer/user is eligible. |
| [ESC3](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc03/) | Enrollment-agent issuance rights, permitted on-behalf-of subjects, target templates and authorized signatures. | Agent authority is restricted on both issuance stages; possession of an agent-purpose certificate alone does not prove universal delegation. |
| [ESC4](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc04/), [ESC5](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc05/), [ESC7](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc07/) | Effective template, PKI-container, enrollment-service and CA ACLs; publication authority; approval authority and change provenance. Preserve forest versus domain ownership boundaries. | Separate certificate management from CA administration and template publication. Demonstrate the writable property and privileged consumer without changing either. |
| [ESC6](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc06/), [ESC9](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc09/), [ESC10](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc10/), [ESC14](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc14/) | CA identity-supply policy, security-extension handling, effective KDC/Schannel mapping, mapping-attribute ACLs and mapping type. | Strong mapping must also be administrator-controlled. Historical registry defaults in these pages are not current Windows defaults; match supported builds and enforcement stages before assigning impact. |
| [ESC8](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc08/), [ESC11](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc11/) | Map CA hosts **and separate enrollment IIS servers**, endpoint authentication, transport protection, extended protection and RPC packet privacy. Record discovery-tool version and visibility. | CA-only discovery cannot establish absence of remote enrollment endpoints. An NTLM challenge alone does not establish relay feasibility. Review HTTP and RPC independently; do not coerce authentication as a discovery test. |
| [ESC12](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc12/), [Golden Certificate](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-golden-certificate/) | CA signing authority, HSM authentication-secret custody, key-use/export policy, backup access, audit logs and incident recovery responsibilities. | HSM presence is not a complete protection claim; unauthorized signing capability and key extractability are different findings. Review incident trust replacement and revocation with the PKI owner; password rotation alone does not restore compromised CA trust. Never collect a private key as evidence. |
| [ESC13](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc13/) | Enrollment eligibility → authentication purpose → issuance-policy OID → linked group → resource authority. | Validate the complete policy-to-group chain and effective group rights; an OID or certificate by itself is not elevated resource access. |
| [ESC15](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc15/) | Template schema, subject-supply settings, issued application policies and patch applicability. | Keep the CVE-2024-49019 claim conditional on vendor advisory/build evidence. Inventory matching is not a successful reproduction, and patch-sensitive source examples are not current behavior guarantees. |

The overview contains newer CVE and broad LDAPS/error-message claims not independently
verified here. Keep them as research leads, not confirmed vulnerabilities or universal
protocol rules. No live domain or lab procedure was tested during this source review.

## Cheatsheets and network discovery

Owner: `infrastructure`; `credential-access` only for approved offline hash review.
Skills: `network-services`, `evidence-hygiene`, `password-cracking` where appropriate.
Source: [Network Discovery](https://swisskyrepo.github.io/InternalAllTheThings/cheatsheets/network-discovery/).

Classify a proposed activity before selecting tools:

- **Passive observation:** supplied neighbor/DNS/DHCP inventory and historical logs.
- **Bounded discovery:** expressly approved host/port queries with a request budget.
- **Authenticated enumeration:** specific approved principal and directory/resource.
- **Traffic manipulation:** poisoning, interception or relay—NOT authorized by the
  discovery category or this resource.

Record source vantage point/interface/VLAN, IPv4/IPv6, timestamp, address/name,
discovery method, ownership confidence and scope decision. MAC OUI is a vendor hint,
not ownership; ARP is local-link IPv4, not cross-subnet/IPv6 discovery. Neighbor caches
can be stale, DNS split-horizon and ICMP filtered. A failed ping is not host absence;
an open port/banner is not vulnerability or service ownership proof.

Reconcile contradictory inventory using a minimal permitted query, not broad rescans.
Use current DNS service-record documentation; do not copy a mislabeled Global Catalog
example as authoritative. Apply scope checks to discovered addresses before connecting.

PowerShell, hash-cracking, AS400, Liferay, kiosk and shell cheatsheets in upstream
navigation are separate follow-up topics, not a license to run every command. For a
command reference record platform/version, required privileges, side effects, output
sensitivity and cleanup. Offline hash work uses owner-supplied synthetic samples only;
shell/credential-extraction material remains reference-only here. Do not treat a
cheatsheet as an installation manifest or execute downloaded scripts automatically.

Handoff: evidence-backed asset/permission map, denied/not-tested distinctions, exact
unmet prerequisites, scope exclusions, collection gaps and control-owner remediation.