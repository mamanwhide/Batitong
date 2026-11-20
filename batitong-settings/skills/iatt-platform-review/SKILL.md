---
name: iatt-platform-review
description: "Use when reviewing Docker, Kubernetes, MSSQL authorization and execution controls, GitHub/GitLab/Azure Pipelines/Buildkite/CircleCI/Drone, runner isolation and package/build trust with defensive IATT evidence and version checks."
sources: https://swisskyrepo.github.io/InternalAllTheThings/
---

# Containers, databases and DevOps trust boundaries

Apply the [parent contract](../internal-all-the-things/SKILL.md). Docker and Kubernetes
retain their earlier selected-article synthesis. On 2026-09-09, the complete non-code
prose, tables, lists and reference lists of all 5 database and 9 DevOps pages in the
[canonical sitemap](https://swisskyrepo.github.io/InternalAllTheThings/sitemap.xml)
were read. Exact canonical paths are the 14 source links in the matrices below.
Full Markdown was retrieved over HTTPS from
[InternalAllTheThings revision 203bb0c0b290bf7c9158c32d43523b8d66f292c1](https://github.com/swisskyrepo/InternalAllTheThings/tree/203bb0c0b290bf7c9158c32d43523b8d66f292c1),
also GitHub HEAD at review time (commit date 2026-08-16). Leaf URLs map to the same
upstream docs path with a Markdown extension. The DevOps index resolves to
[the pinned DevOps README](https://github.com/swisskyrepo/InternalAllTheThings/blob/203bb0c0b290bf7c9158c32d43523b8d66f292c1/docs/devops/README.md);
the suggested docs/devops.md URL returned 404 and was not used as source content.

Fenced code was omitted from reading output. No payloads, inline command recipes,
exploit chains or substantial upstream passages are imported. These are original
defensive controls, often more detailed than the short provider leaves.
**All pages reviewed does not mean techniques validated.** No target tests, jobs,
package installs, credential collection, evasion or C2 deployment were performed.
External references, linked tools and image contents were not recursively reviewed.
Current provider behavior still needs vendor confirmation. The parent catalog and
coverage manifest remain their older selected-page snapshot; this guide records the
expanded database/DevOps review without changing those resources.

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

### Database assessment matrix — exact reviewed inventory (5)

These five leaves all concern MSSQL; reading the entire section is not a review of
every database engine. Use owner-supplied catalog/configuration exports limited to
approved instances. Capture engine/edition/build, host OS, SQL versus integrated
authentication, original/effective principal and database context. Visibility filters
and missing metadata permissions must be recorded rather than interpreted as absence.

| Reviewed source | Prerequisite and assessment coverage | Evidence limits, version checks and remediation |
|---|---|---|
| [mssql-audit-checks](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-audit-checks/) | Review login/database-user impersonation grants, ownership, signing and trust settings in context. Identify who can change them, not just who currently holds a fixed role. | Retain sanitized grants/denies, owner identity and trust settings. Nested execution context requires explicit evidence; db_owner or TRUSTWORTHY alone is insufficient. Review current server/database scope semantics. Remove unnecessary impersonation/trust, use constrained module signing where appropriate and separate privileged owners. The source warns some “audit” tooling loads outbound code; it is not run here. |
| [mssql-command-execution](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-command-execution/) | Assess shell procedures, extended procedures, CLR assemblies, OLE Automation, SQL Agent subsystems/proxies and external-script services independently. Prerequisites include installed/enabled feature, effective execution or configuration permission, permitted module/subsystem and actual service/proxy OS identity. | Use enabled-feature settings, approved assembly hashes/signers, job metadata and service-account policy, not execution output. SQL Server 2017+ CLR strict security, assembly trust, Agent role/proxy scope, external-language runtime and managed-service feature differences matter. Disable unused execution features; patch runtimes, constrain module trust and minimize service identities. No feature enablement, DLL loading, job creation or execution. |
| [mssql-credentials](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-credentials/) | Review credential/proxy ownership, allowed Agent subsystems, principals permitted to use them and service-account separation. Credential metadata visibility is not access to its secret or permission to run every subsystem. | Accept sanitized credential-to-proxy-to-job mappings, rotation dates and access/audit policy; never password hashes, decrypted credentials or job-based identity proofs. Historical SQL 2000/2005/2012/2014 hash tables do not describe all current builds. Use supported authentication, owner-managed rotation and tightly scoped proxies; no harvesting, cracking or credential reuse. |
| [mssql-enumeration](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-enumeration/) | Establish approved instances, databases, encryption configuration and principal/role grants from owner inventory. Distinguish transport TLS, storage encryption and row/column authorization. | Retain build, encryption-state metadata, grant summaries and collector provenance. Transparent encryption protects stored media, not against an already authorized SQL reader; it does not automatically grant administrators access to every encryption scheme. Scope metadata views and remove excessive grants. No domain discovery, cross-table samples or database dumps; even a few production rows can expose sensitive data. |
| [mssql-linked-database](https://swisskyrepo.github.io/InternalAllTheThings/databases/mssql-linked-database/) | Review every approved link's provider, local-to-remote login mapping, delegation, RPC/data-access settings and remote authorization separately. System databases can contain security-relevant configuration and are not categorically irrelevant. | Preserve per-link configuration and explicit scope approvals, not crawled table contents. A link entry, successful connection or version query does not prove OS execution or onward access. Check provider support, TLS/delegation and SQL versus managed-service differences. Remove unused links and broad default mappings; constrain remote principals and disable unnecessary RPC. No link crawling or remote procedure calls. |

For SQL handoff include the exact permission/feature combination, observed configuration,
unmet prerequisites, evidence visibility limits and an owner-specific change proposal.
Prefer existing SQL Audit/Extended Events and job-history evidence with recorded capture
coverage. Absence of an event is not an authorization denial. Owner acceptance criteria
should preserve legitimate jobs while denying an explicitly approved low-privilege test
identity; no such acceptance test was performed in this documentation task.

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

The provider leaves below have now been read in full outside code fences. Their event,
approval, identity and runner models are not interchangeable. A build system executing
repository code is normally intended behavior; a finding needs an unintended crossing
into a more trusted identity, host, resource or release artifact. Do not label a generic
build step as a vulnerability without the effective trigger and protection settings.

### CI/provider assessment matrix — exact reviewed inventory (9)

Use sanitized workflow and organization/project policy snapshots plus historical run
metadata. For each provider record hosting model, service/server release when available,
runner/agent version and executor, repository revision, trigger event, checked-out
revision, fork/source trust, approval state, token scope and resource bindings. Record
settings not expressible in repository YAML; a repository-only review is incomplete.

| Reviewed source | Assessment and prerequisite conjunction | Evidence, version caveats and remediation |
|---|---|---|
| [devops/ index](https://swisskyrepo.github.io/InternalAllTheThings/devops/) | Map contributors, configuration writers, build approvers, runner administrators and deployment owners. Determine which source revision supplies code versus trusted configuration, and which identity/resources become reachable. | Retain sanitized trigger/configuration/identity lineage and run timestamps. The index's tool list is not a read-only tool allowlist. No tools or linked lab were installed/reviewed. Separate untrusted build and deployment stages, require protected promotion and scope runner/resource access. |
| [cicd-azure-devops](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-azure-devops/) | Review YAML and UI/classic definitions, repository provider, branch build-validation policies, fork settings, queue/edit rights and parameter/variable handling. Evaluate project versus collection build identity, service connections, variable groups, secure files, environments and agent-pool authorization independently. | Source mentions AzureRM, GitHub, AWS, SonarQube and SSH connections: record provider type and authorized consumers, never credentials. A YAML PR trigger is not universal evidence: Azure Repos Git PR validation uses branch policies, and Services/Server features differ. Require checks outside untrusted YAML, resource-specific approvals, project-limited job identity and restricted service connections; prefer appropriately bound workload federation. |
| [cicd-buildkite](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-buildkite/) | Review pipeline source, dynamic pipeline upload authority, hooks/plugins, fork-build settings, queues/clusters, agent identity and access to cloud/container resources. Determine whether untrusted jobs can select a privileged execution pool. | Use sanitized pipeline/settings, agent configuration, approved hook/plugin digests and queue bindings. The source is a short self-hosting warning, not a complete provider model; check actual hosted/self-hosted architecture and current agent/cluster controls. Isolate queues by trust, restrict pipeline upload/agent administration, pin plugins and rebuild worker environments between trust levels. |
| [cicd-circle-ci](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-circle-ci/) | Review fork-build and secret-sharing settings, contexts/restrictions, approval jobs, reusable orbs, dynamic configuration, workspaces/caches and runner resource classes. Establish which actor and revision can reach a restricted context. | Retain project settings, context consumers/restrictions and historical executor/approval metadata. Do not assume the source's default fork behavior covers every VCS integration or Server release. Pin orbs, separate caches/workspaces across trust boundaries and scope contexts to approved workloads. An approval job alone does not secure an editable downstream privileged workflow. |
| [cicd-drone-ci](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-drone-ci/) | Review event/ref filters, repository trust flags, secret event restrictions, privileged plugins, runner selection, host volumes and Docker/Kubernetes/exec runtime identities. Trace who can change repository and server-side trust settings. | Use sanitized repository settings and runner/server configuration with plugin digests. Self-hosted does not automatically mean host or cluster administrator. Drone edition/version, runner type and configuration extensions affect behavior. Separate trusted runners, disable unnecessary privileged execution/host mounts and bind secrets to approved events and repositories. |
| [cicd-github-actions](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-github-actions/) | Review PR versus privileged triggers, workflow-run/artifact provenance, reusable workflows, input expression handling, token permissions, environments and OIDC claims. Examine bot/Dependabot trust separately from human contributor approval. | Retain trusted workflow revision, checkout SHA, approval/settings snapshots, artifact producer and runner-group access. “Ephemeral” registration is not proof of host/disk teardown; a missing action repository is not proven claimable. GitHub.com/GHES and action/runner releases differ. Pass untrusted values as data, pin actions, protect deployment environments and bind OIDC to intended repository/ref/environment. |
| [cicd-gitlab-ci](https://swisskyrepo.github.io/InternalAllTheThings/devops/cicd-gitlab-ci/) | Review merged includes/templates, MR/fork/parent and child-pipeline context, protected refs/runners/environments, variable scope and job-token access. Map runner administration and shell/Docker/Kubernetes/SSH executor identity to shared resources. | Retain effective pipeline config, runner scope, variable metadata, token allowlists and sanitized SSH host-key policy. Legacy registration-token workflows and blanket Docker/SSH safety claims need current-version checks. Nonprivileged containers still require socket/mount/kernel isolation; masked variables do not constrain malicious job code. Use current runner authentication, protected scoped runners, least-privilege job tokens and verified host keys. |
| [package-managers](https://swisskyrepo.github.io/InternalAllTheThings/devops/package-managers/) | Treat package lifecycle hooks, Python build backends, shell wrappers, Maven/Gradle plugins, Bazel actions, Make/Rake tasks and MSBuild targets as executable build inputs. Require a reachable invocation, attacker-controlled revision and unintended privileged context before claiming risk. | Record lockfiles, wrapper/toolchain hashes, build flags, dependency sources and actual invocation from sanitized logs. Neither a build filename nor an install script guarantees execution. Version-specific lifecycle/sandbox behavior matters. Protect executable build inputs, pin sources/integrity, isolate builds and keep deployment credentials out; do not publish packages or run hooks to prove exposure. |
| [secrets-enumeration](https://swisskyrepo.github.io/InternalAllTheThings/devops/secrets-enumeration/) | Review access/retention for repositories, history, snippets, logs, artifacts, caches and CI secret stores using owner-approved sanitized inventories. Separate secret administration, metadata visibility and runtime injection authority. | Source extraction tools may create malicious pipelines; none are used. Accept owner-reported exposure locations, fingerprints and revocation metadata, not values or token-use tests. Scanner matches alone do not establish usable secrets. Remove secrets from executable build inputs/history via owner response, revoke/rotate affected material, restrict retention/readers and adopt short-lived scoped identities. |

### Package and build-input depth

The package-managers leaf covers eight build families; these controls are local synthesis,
not imported payloads. Review the actual invocation and repository revision rather than
assuming every recognized file is executed. No dependency installation/build is required
for this documentation-only review.

| Build family | Evidence and prerequisite | Version-aware remediation |
|---|---|---|
| JavaScript/TypeScript | Inspect lifecycle/custom scripts, package-manager config, lockfile provenance and the CI command. A build/test script is not automatically executed by every install. | Record npm/yarn/pnpm version and lifecycle policy. Pin dependency sources, restrict hooks where compatible and isolate any necessary hook execution. |
| Python | Review declared build backend, build-system requirements, legacy setup entry points and actual packaging frontend. Metadata preparation/build can execute backend code. | PEP 517 build isolation manages dependencies; it is not an OS security sandbox. Pin build requirements and build without deployment credentials in a separate worker. |
| Shell wrappers | Review invoked shell, sourced files, path resolution, executable revision and working directory; an uninvoked script is not a reachable sink. | Check OS/shell differences, quote/pass data safely, protect wrappers and use trusted tool paths. |
| Maven/Gradle | Review wrapper distribution integrity, plugin repositories, lifecycle/task bindings and inherited build configuration. | Pin reviewed wrappers/plugins, verify downloads and restrict build identity; updating application dependencies alone does not secure build plugins. |
| Bazel | Review external repositories, rules/toolchains, actions and local/remote executor and cache trust. | Verify actual sandbox/remote-execution settings for the installed release; do not equate a declared action with containment. Restrict shared cache writers and isolate credentials. |
| Make | Review selected targets, included makefiles, variable expansion and recursively invoked commands, not only the top-level target name. | Behavior differs across Make implementations. Protect included inputs, constrain environment/tool paths and keep privileged deployment outside contributor-controlled recipes. |
| Rake | Review loaded Ruby tasks, dependencies and task selection as executable Ruby inputs. | Record Ruby/Rake and dependency versions; lock sources and isolate task evaluation from release privileges. |
| C#/MSBuild | Review project imports, SDK resolution, NuGet assets and pre/post-build/custom targets with actual restore/build invocation. | SDK/MSBuild/platform differences affect evaluation. Pin approved SDK/import sources, protect targets and separate package/build identity from signing and publication. |

### Evidence quality, stop conditions and handoff

1. **Prerequisite record:** actor's demonstrated write/control scope, exact event, config
   revision, executed code revision, required approvals and intended privileged resource.
   UI settings and policy exports must corroborate the YAML interpretation.
2. **Evidence record:** sanitized historic run ID/time, workflow/job identity, runner
   allocation/teardown evidence, resource authorization and artifact provenance. Do not
   retain environment dumps, credentials, user source beyond scope or production data.
3. **Claim boundary:** static input propagation or a broad token grant is an observed
   configuration risk, not demonstrated compromise. Historic job success does not prove
   an external contributor could trigger the same job with current policies.
4. **Stop condition:** any proposal requiring a PR, workflow edit, job trigger, runner
   registration, artifact publication, package installation, secret access or third-party
   tenant interaction exceeds this documentation task. Record the missing evidence instead.
5. **Remediation acceptance:** name the repository, identity and runner owners; specify
   the trust boundary to preserve, protected resource settings, version compatibility and
   owner-managed rollout/rollback. A later approved synthetic test should leave ordinary
   untrusted builds functional while denying deployment identity and protected resources.

Remaining limits: all 14 scoped database/DevOps pages were read to their ends outside
code fences; no canonical page remains unread. Buildkite, CircleCI, Drone and Azure
Pipelines source leaves are particularly sparse. Provider defaults, current releases,
linked tools, third-party articles and the GitHub Actions diagram were not independently
validated. Jenkins has an existing owner but no leaf in these nine DevOps sitemap pages;
this is not a Jenkins-specific source review. Docker/Kubernetes coverage is unchanged,
and neither source review nor documentation checks establish target exploitability.