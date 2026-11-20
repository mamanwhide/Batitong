# Containers, databases and DevOps trust boundaries

Apply the [parent contract](../SKILL.md). Original synthesis from selected Docker,
Kubernetes, MSSQL, DevOps and GitHub Actions articles read 2026-09-09.

## Docker

Owners: `docker`, `container-registry`; skills `hunt-k8s`, `container-escape` only
where relevant and permitted. Source:
[Docker](https://swisskyrepo.github.io/InternalAllTheThings/containers/docker/).

Inventory target daemon/context, rootful/rootless mode, user namespaces, runtime/kernel,
socket permissions, remote API authentication, mounted paths, capabilities, seccomp/
LSM profiles and image digests. The Batitong container and its mounted Docker socket
are execution infrastructure, not targets. Never use the local socket to test a remote
Docker finding or mount host paths as proof.

Review daemon control, registry pull/push permissions and workload privileges as separate
boundaries. A socket path or port 2375/2376 is not proof of usable unauthenticated API
access. Container root is not automatically host root, while usable control of a
rootful daemon can have major host implications. For image exposure, inspect only
approved local image layers; deleting a file in a later layer does not remove the
earlier bytes. Redact any discovered secrets without attempting their use.

Use configuration evidence and an approved harmless metadata query if necessary.
No new containers, exec, privileged mounts or escape attempts are authorized here.
Historical cgroup-v1 paths do not apply automatically to cgroup v2; CVE applicability
depends on runtime build, backports and deployment restrictions. Recommend authenticated
daemon access, least privilege, safer build-secret handling and rotation by the owner.

## Kubernetes

Owners: `kubernetes`, `container-platform`; skills `hunt-k8s`, `cloud-k8s`.
Source: [Kubernetes](https://swisskyrepo.github.io/InternalAllTheThings/containers/kubernetes/).

Use approved manifests/RBAC exports to build principal → binding → role → resource →
verb → namespace/cluster map. Include non-resource URLs, subresources, impersonation,
bind/escalate constraints and admission policy where relevant. Distinguish permissions
to request a pod from admission allowing its requested security context.

Record cluster identity/context, API version, namespace, workload identity, token
audience/expiry, automount settings, security context, host mounts and network policy.
A token mount does not prove cluster-wide access. Reading `kube-system` remains
namespaced access; its name does not make the request cluster-scoped. Listing Secrets
can return secret values, so it is not a harmless inventory default.

Review API-server/kubelet/etcd exposure through target configuration and approved logs.
An open endpoint does not prove anonymous execution. Prefer known canary resource
metadata and explicit expected-denied controls; do not exec into pods, create workloads,
retrieve tokens/secrets, follow node proxies or modify cluster roles from this module.
Projected tokens, deprecated API groups and removed PodSecurityPolicy (1.25+) require
version-aware interpretation. A privileged pod does not automatically have a Docker
socket mounted. Handoff each control plane, node and namespace boundary separately.

## SQL Server and linked databases

Owner: `sql-databases`; skills `network-services`, `hunt-sqli` as applicable.
Sources: [Audit Checks](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-audit-checks/),
[Linked Database](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-linked-database/).
The IATT database section is MSSQL-focused; it does not supply equivalent depth for
every engine. Route PostgreSQL/MySQL/NoSQL to their existing specialist methodology.

1. Identify SQL Server versus Azure SQL Database/Managed Instance, build/patch level,
   instance/database, original login, effective execution context and authentication.
2. Review server login versus database user, fixed/custom role membership, grants/
   denies, ownership, impersonation grants and `TRUSTWORTHY` configuration. `db_owner`
   is not `sysadmin`; `TRUSTWORTHY` alone is not demonstrated escalation.
3. Map each linked-server hop: local mapping, remote principal, provider, data access,
   delegation and RPC settings. A linked-server entry is not a working connection,
   and a successful query is not remote OS execution. Each remote host requires scope.
4. Prefer SELECT on narrowly approved metadata or canary rows. Review audit tooling
   before use: the source warns some audit functions perform outbound requests and
   load additional tools. Do not treat a function named 'audit' as read-only.
5. Stop before server-setting changes, command-execution features, credential extraction
   or unapproved links. Return the shortest proven permission path with unmet conditions.

Retain redacted principal/context and configuration evidence, not business records.
Recommend narrowly scoped login mappings, ownership/role corrections and disabling
unneeded trust/execution features through an owner-managed change process.

## CI/CD and package/build trust

Owners: `github`, `gitlab`, `jenkins`, `gitops`; `azure` for Azure DevOps context.
Skills: `hunt-cicd`, `supply-chain-attack-recon`, `hunt-source-leak`.
Sources: [CI/CD overview](https://swisskyrepo.github.io/InternalAllTheThings/devops/),
[GitHub Actions](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-github-actions/).

Model event → trusted workflow revision → checked-out code → expression evaluation →
shell/action → job identity → secret/resource. Examine what an external contributor
controls at each step, not just whether a workflow has a privileged event name.

| Boundary | Review evidence | False-positive control |
|---|---|---|
| Untrusted PR/input | Event semantics, checkout revision, input-to-shell flow, approvals | PR submission is not trusted-branch write access |
| Job token / OIDC | Permissions, subject/audience conditions, environment protection | Token issuance is not cloud role assumption |
| Runner isolation | Persistent workspace/cache, executor/image, service account | 'Ephemeral' label does not prove underlying host destruction |
| Third-party actions/packages | Pinned revision, owner, lockfile, integrity, install/build hooks | A floating ref or internal name alone is not proven compromise |
| Artifacts/logs | Access policy, retention, masking and sanitized canary evidence | Scanner string match is not a valid usable secret |

Review local workflow copies and sanitized historic logs first. An isolated fixture can
demonstrate unsafe input propagation without deployment credentials or a live trusted
pipeline. Do not open trigger PRs, start jobs, register runners, publish packages or
reuse leaked credentials via this resource. Third-party provider infrastructure is
not implicitly included in a repository's scope.

For GitLab, Azure DevOps, Buildkite, CircleCI and Drone use the links in the topic
catalog to check their own event/approval/runner models; GitHub semantics are not
portable. Those product-specific leaves remain follow-up coverage, not verified here.
Record GitHub.com versus Enterprise Server and actual action/runner versions. Report
the full reachable trust-boundary failure with remediation (safe input passing,
least-privilege tokens, pinned dependencies, isolated runners and restricted OIDC).