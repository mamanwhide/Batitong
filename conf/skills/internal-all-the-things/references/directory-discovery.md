# Active Directory and discovery evidence

Apply the [parent contract](../SKILL.md). Original synthesis from ACL/ACE, ESC index,
ESC1 and Network Discovery articles read 2026-09-09; no directory mutations or network
tests were performed. Other AD/cheatsheet links are follow-up references.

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
The catalog is navigation; ESC1 was read for a concrete prerequisite example.

Review template publication, enrollment ACLs, intended usage/EKUs, subject/SAN supply,
approval/signature requirements, CA permissions, trust and current mapping policy.
An ESC1 candidate needs a combination of permissive enrollment, authentication-capable
usage and identity selection without sufficient issuance restrictions—not one flag.
Separate template permissions from CA permissions, certificate issuance from successful
authentication, and authentication from effective access to a resource.

Record CA/DC patch levels, certificate binding/enforcement policy and template revision.
Historical certificate-mapping assumptions can change with strong-binding enforcement.
Do not claim that every ESC class works on every patched deployment. Other ESC entries,
Kerberos, SCCM/WSUS and trust topics require their own source/prerequisite review before
use; they are not automatically validated by reading ESC1.

Default proof is sanitized configuration plus a precise missing control. If an owner
separately authorizes a lab canary certificate test, record issuance and authentication
as different outcomes, with expiry/revocation cleanup owned by the administrator.
Password reset does not revoke an issued certificate. Never retain private keys in
prompts, findings or reports. Recommend least-privilege enrollment, restricted identity
supply, appropriate approval/mapping and supported patch levels.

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