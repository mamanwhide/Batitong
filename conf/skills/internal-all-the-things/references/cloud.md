# Cloud authorization review: AWS, Azure and IBM

Apply the [parent scope and evidence contract](../SKILL.md). Selected IATT IAM,
Azure token and both IBM articles were read 2026-09-09. Other links in
[topics](topics.md) are follow-up references, not verified procedures.

## AWS

Owner: `aws`. Skills: `cloud-iam-deep`, `hunt-cloud-misconfig`.
Source: [AWS IAM](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-iam/).

Start with the approved account, region, principal ARN/type, session provenance and
permitted resources. Never inherit a toolbox login or provider credential. Use supplied
policy exports before considering an active check. A cross-account trust policy is a
new authorization boundary; it does not add the other account to the campaign scope.

| Question | Review inputs | Evidence limitation |
|---|---|---|
| Effective action on a resource? | Identity/resource policies, conditions, boundary, session policy, organization controls, explicit deny | A lone Allow does not establish effective permission |
| Role assumption? | Caller permission, role trust, external ID/MFA/tags and organization constraints | Trust relationship alone is insufficient |
| Delegation to a service? | Role-passing permission, allowed service, service action and role scope | `iam:PassRole` alone is not an assumed session or arbitrary execution |
| Public storage/data? | Bucket/object policy, public-access controls, access points, relevant encryption policy | Listing metadata does not prove object read or decryption |
| Workload/identity linkage? | EC2/Lambda/SSM/Cognito identity mapping and least-privilege assignments | Service presence or token issuance is not administrative access |

For each candidate write a full conjunction of prerequisites and identify the missing
fact. Prefer a single permitted read of a known synthetic object using an approved
test identity and an expected-denied control. Avoid policy changes, role assumption
into unapproved accounts, metadata probing on the execution host, secret retrieval
and bulk inventory/data downloads. A denied action only disproves that action in that
context; incomplete permissions to enumerate must remain a coverage limitation.

Retain redacted request ID, policy version, time, principal/resource aliases, result
and expected policy. Correlate with owner-provided audit events where available; not
every service/data event is logged by default. IATT action names and old service/runtime
examples need checking against current AWS IAM service-authorization documentation.
Remediate the precise trust/condition/resource scope and unnecessary service grants.

## Azure / Entra

Owners: `azure` and `entra-id`. Load `azure-token-access` for detailed artifact,
audience, cache, PRT/FOCI and current-platform caveats. Source:
[Access and Tokens](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-access-and-token/).

Map tenant → principal → client → resource audience → delegated/application permission
→ directory role or Azure RBAC assignment → data-plane authorization. These are not
interchangeable. Record the subscription and sovereign-cloud context separately from
the directory. Resource discovery is not permission to list every tenant or read data.

Review role/consent scope, managed-identity ownership, app registration versus enterprise
application, workload isolation and Conditional Access evidence. Distinguish Graph
directory access, ARM management actions, Storage object access and Key Vault data
access. A token's claims are unverified metadata until validated by the intended
resource; an MFA claim or normal refresh is not a policy bypass.

Use approved canary-resource comparisons and redacted sign-in/correlation logs for a
specific authorization hypothesis. Do not replay refresh tokens, extract caches,
register devices/apps or change consent/policy. Legacy AzureAD/AAD Graph instructions,
old cache files and platform-specific managed-identity endpoints must not be generalized.
Return identity-plane and resource-plane findings separately with appropriate owners.

## IBM Cloud: service identity, Object Storage and databases

Owners: `infrastructure` coordinates IBM account/service context; `storage` reviews
object storage; `sql-databases` or `nosql-databases` reviews the observed engine.
There is no configured `ibm-cloud` agent. Do not dispatch a fabricated agent name.
Skills: `hunt-cloud-misconfig`, `network-services`, `hunt-sqli`/`hunt-nosqli` as relevant.
Sources: [Object Storage](https://swisskyrepo.github.io/InternalAllTheThings/cloud/ibm/ibm-cloud-object-storage/),
[Managed Databases](https://swisskyrepo.github.io/InternalAllTheThings/cloud/ibm/ibm-cloud-databases/).

These upstream articles are brief service/SDK introductions, not a comprehensive IBM
security methodology. The review structure below is local synthesis; verify service
semantics against current IBM documentation before an API validation proposal.

1. Record approved account, resource group, service instance/CRN, region, endpoint
   type and test service ID/user. Separate an IAM API key from service credentials
   and any S3-compatible HMAC credentials; keep all values out of evidence/context.
2. Review platform-management roles versus service-data roles and resource scoping.
   An operator who can see/manage an instance need not have bucket/object or database
   access. AWS-looking endpoint/SDK syntax does not imply AWS IAM policy semantics.
3. For Object Storage, inspect bucket/object access settings, public/private/direct
   endpoint choice, lifecycle/retention, encryption/key ownership and access logs.
   A storage class is a cost/access-pattern setting, not an access-control boundary.
   Regional/resiliency choices do not prove a particular recovery or residency policy.
4. For managed databases, identify engine/version, native database user/role, service
   credential permissions, TLS CA/hostname validation, network restrictions and backup
   access. Example connection strings without explicit TLS verification are not secure
   templates. Cloud IAM visibility is distinct from database-native authorization.
5. Propose a read of an owner-created canary object/row with a narrowly scoped test
   identity. Compare with the documented denial for another approved identity. Do not
   discover bucket names by brute force, disable certificate verification, download
   real backups or modify retention/keys. Stop at unexpected tenant/resource or data.

Handoff: instance/endpoint aliases, policy snapshot, engine/SDK version, test identity
provenance, canary result, negative control, logging limits and owner-specific fix.
Check current service plans, supported engines and SDK authentication independently;
marketing durability/compliance statements are not deployed-configuration evidence.