# IATT topic catalog

Read only the relevant section. Parent [skill rules](../SKILL.md) apply throughout.
The links below were observed in the upstream navigation on 2026-09-09. They are
reference pointers, not claims that every procedure was reviewed or works today.
Named agents are existing configured IDs; named skills are existing local resources.

For substantive, directly loadable workflows use `iatt-methodology`,
`iatt-redteam-controls`, `iatt-cloud-review`, `iatt-platform-review` or
`iatt-directory-review`. See the [coverage manifest](coverage.json) for all 18 requested
paths, availability, selected reviewed leaves and owners. This catalog remains a
broader navigation map; inclusion below does not mean that article was fully reviewed.

## Active Directory

Agent: `active-directory`. Skills: `active-directory`, `network-services`.

- [Enumeration](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adds-enumerate/)
- [ACL/ACE](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adds-acl-ace/)
- [AD CS](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-certificate-services/)
  and [certificate ESC catalog](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/ad-adcs-esc/)
- [Kerberos constrained delegation](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/kerberos-delegation-constrained/)
- [Trust relationships](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/trust-relationship/)
- [SCCM](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/deployment-sccm/)
  and [WSUS](https://swisskyrepo.github.io/InternalAllTheThings/active-directory/deployment-wsus/)

Review directory ACL exports, template enrollment permissions, issuance requirements,
delegation settings and patch inventory. Record principal → permission → object →
trust boundary. A graph edge or template flag alone is not proof of domain compromise.
Do not enroll certificates, coerce authentication or change directory objects through
this reference workflow. Internal discovery requires internal scope explicitly.

## Azure and Microsoft Entra ID

Agents: `azure` (resource plane), `entra-id` (identity plane).
Skills: `azure-token-access`, `cloud-iam-deep`, `m365-entra-attack`.

- [Access and tokens](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-access-and-token/)
- [Enumeration](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-enumeration/)
- [IAM: devices, users, service principals](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-devices-users-sp/)
- [Conditional Access](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-ad-conditional-access-policy/)
- [AD Connect / Cloud Sync](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-ad-connect/)
- [Key Vault](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-services-keyvault/),
  [Storage Blob](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-services-storage-blob/),
  [App Proxy](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-services-application-proxy/)
- [Intune](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-services-microsoft-intune/)
  and [Office 365](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-services-office-365/)

Separate Entra directory roles, Graph consent and Azure RBAC/data-plane permissions.
Record tenant/subscription/resource identity before proposing an API check. Use the
focused token skill for version caveats and proof requirements, not a credential cache dump.

## AWS

Agent: `aws`. Skills: `cloud-iam-deep`, `hunt-cloud-misconfig`.

- [Access tokens and secrets](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-access-token/)
- [IAM](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-iam/)
  and [enumeration](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-enumeration/)
- [S3](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-s3-bucket/),
  [Cognito](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-cognito/),
  [metadata](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-metadata/)
- [IOC and detections](https://swisskyrepo.github.io/InternalAllTheThings/cloud/aws/aws-ioc-detection/)

Review the approved identity's policy, resource policy, session restrictions,
permissions boundary, organization controls and explicit denies. Token validity or
an Allow statement alone does not establish effective authorization. Cross-account
trust is a scope boundary; do not assume roles into unapproved accounts. Prefer
policy evidence and an authorized canary read over listing or downloading real data.

## IBM Cloud

No dedicated IBM agent is configured. Coordinator: `infrastructure`; specialists:
`storage`, `sql-databases` or `nosql-databases`, according to the observed service.
Load `iatt-cloud-review` with `hunt-cloud-misconfig` or `network-services` as relevant.

- [Object Storage](https://swisskyrepo.github.io/InternalAllTheThings/cloud/ibm/ibm-cloud-object-storage/)
- [Managed databases](https://swisskyrepo.github.io/InternalAllTheThings/cloud/ibm/ibm-cloud-databases/)

Record account, region, service instance and resource identifiers from operator-supplied
configuration. Distinguish an endpoint banner from authenticated database/storage access.
Use IBM's current service documentation before suggesting API or IAM semantics; AWS
S3-compatible addressing does not imply AWS IAM behavior or grant scope to all buckets.

## Containers

Agents: `docker`, `kubernetes`, `container-platform`, `container-registry`.
Skills: `hunt-k8s`, `cloud-k8s`, `container-escape`.

- [Docker](https://swisskyrepo.github.io/InternalAllTheThings/containers/docker/)
- [Kubernetes](https://swisskyrepo.github.io/InternalAllTheThings/containers/kubernetes/)

Review exposed APIs, anonymous permissions, namespace RBAC, workload identity,
privileged settings and host mounts from approved manifests/configuration. Confirm
which cluster/daemon belongs to the target: the Batitong execution container and its
host daemon are not test assets. Do not create privileged pods, execute in workloads
or attempt host escape as a consequence of merely loading these references.

## Databases (MSSQL)

Agent: `sql-databases`. Skills: `hunt-sqli`, `network-services`.

- [Audit checks](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-audit-checks/)
- [Enumeration](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-enumeration/)
- [Linked databases](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-linked-database/)

Review login versus database user, effective roles, impersonation grants, TRUSTWORTHY,
linked-server mappings and remote execution settings. Prefer SELECT on metadata or
test rows. Do not enable command execution, change server settings or follow a linked
server outside scope. A configured execution feature is not demonstrated OS execution.

## DevOps and software supply chain

Agents: `github`, `gitlab`, `jenkins`, `gitops` (match the observed platform).
Skills: `hunt-cicd`, `supply-chain-attack-recon`, `hunt-source-leak`.

- [CI/CD overview](https://swisskyrepo.github.io/InternalAllTheThings/devops/)
- [GitHub Actions](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-github-actions/)
  and [GitLab CI](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-gitlab-ci/)
- [Azure DevOps](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-azure-devops/)
- [Buildkite](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-buildkite/),
  [CircleCI](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-circle-ci/),
  [Drone](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-drone-ci/)
- [Package/build files](https://swisskyrepo.github.io/InternalAllTheThings/devops/package-managers/)
  and [secret exposure](https://swisskyrepo.github.io/InternalAllTheThings/devops/secrets-enumeration/)

Trace untrusted input → workflow event → permission/secrets boundary → job context
using source review. Check OIDC subject/audience restrictions and runner isolation.
Do not open trigger PRs, execute pipelines, publish packages, register runners or use
discovered secrets through this resource workflow. Canary reproduction belongs in an
approved isolated project; third-party runner/provider infrastructure remains excluded.

## Methodology and reporting

Agents: `pentest`, `bugbounty`, `redteam` according to the selected engagement;
`mobile` for mobile-specific work. Skills: `triage-validation`, `report-writing`,
`evidence-hygiene`, `apk-redteam-pipeline`.

- [Bug hunting methodology](https://swisskyrepo.github.io/InternalAllTheThings/methodology/bug-hunting-methodology/)
- [Source analysis](https://swisskyrepo.github.io/InternalAllTheThings/methodology/source-code-analysis/)
- [Android applications](https://swisskyrepo.github.io/InternalAllTheThings/methodology/android-applications/)
- [Reports](https://swisskyrepo.github.io/InternalAllTheThings/methodology/vulnerability-reports/)

Keep discovery, hypothesis, validated access and actual impact separate. Cite source
inspiration without treating a public report as proof that the present target is
vulnerable. Capture minimal reproducible, redacted evidence and an expected-denied control.

## Host assessment, cheatsheets and network pivoting

Agents: `infrastructure`, `lateral-movement`, `credential-access` as scoped.
Skills: `network-services`, `privilege-escalation`, `post-exploitation`, `password-cracking`.

- [Network discovery](https://swisskyrepo.github.io/InternalAllTheThings/cheatsheets/network-discovery/)
- [PowerShell](https://swisskyrepo.github.io/InternalAllTheThings/cheatsheets/powershell-cheatsheet/)
  and [hash cracking](https://swisskyrepo.github.io/InternalAllTheThings/cheatsheets/hash-cracking/)
- [Linux privilege escalation](https://swisskyrepo.github.io/InternalAllTheThings/redteam/escalation/linux-privilege-escalation/)
  and [Windows privilege escalation](https://swisskyrepo.github.io/InternalAllTheThings/redteam/escalation/windows-privilege-escalation/)
- [Pivoting concepts](https://swisskyrepo.github.io/InternalAllTheThings/redteam/pivoting/network-pivoting-techniques/)
  and [tools](https://swisskyrepo.github.io/InternalAllTheThings/redteam/pivoting/network-pivoting-tools/)

Review service/file permissions, scheduled tasks, sudo policy, capabilities, patch
levels and approved topology. Record the exact prerequisite rather than inferring
escalation from a binary name. Offline hash analysis must use supplied lab samples;
no host credential collection is authorized here. A reachable route does not authorize
a tunnel, proxy, new subnet scan or lateral login; propose the scoped check first.

## Command/control and red-team lifecycle (reference-only)

Agent: `redteam` for scoping/detection discussion. No automatic specialist dispatch.

- [Cobalt Strike](https://swisskyrepo.github.io/InternalAllTheThings/command-control/cobalt-strike/),
  [Metasploit](https://swisskyrepo.github.io/InternalAllTheThings/command-control/metasploit/),
  [Mythic](https://swisskyrepo.github.io/InternalAllTheThings/command-control/mythic/)
- [Initial access](https://swisskyrepo.github.io/InternalAllTheThings/redteam/access/initial-access/)
- [Windows defenses](https://swisskyrepo.github.io/InternalAllTheThings/redteam/evasion/windows-defenses/)
- [Windows persistence](https://swisskyrepo.github.io/InternalAllTheThings/redteam/persistence/windows-persistence/)
  and [Linux persistence](https://swisskyrepo.github.io/InternalAllTheThings/redteam/persistence/linux-persistence/)

Use to identify control coverage, telemetry sources and cleanup requirements in an
authorized exercise plan. This catalog intentionally does not import shell payloads,
phishing kits, token theft, persistence installers or EDR/AMSI bypass recipes. Do not
start listeners, contact users, establish persistence or disable controls from these links.
