# IATT source review ledger

Date: 2026-09-09. Revision: `203bb0c0b290bf7c9158c32d43523b8d66f292c1`.
This ledger records source reading, not validated offensive procedures or target results.

## Machine-readable per-page inventory

Reconciled on **2026-09-10**, without new upstream reading:
[all 166 exact canonical URLs and current recorded statuses](iatt-article-inventory.json).
Each entry has a domain, one review status and an evidence ID resolving to this ledger
or a canonical guide under [conf/skills](../conf/skills). The inventory includes the
pinned revision, original survey provenance, limitations and a case-sensitive URL-set
digest. Domain means the subject grouping below, not a distinct hostname.

The supplied saved-resource file was absent during reconciliation. Its **original
survey response was recovered from the local chat archive**, including the final
166-link canonical inventory section. Both locations and the original tool-result key
are recorded in the JSON; no URL was guessed or fetched again. The offline validator
does not depend on that private archive remaining available.

| Current status | Pages | Definition |
|---|---:|---|
| `initial-selected` | 18 | Earlier selection with canonical guide evidence, no later persisted per-page review; not a fresh or exhaustive review claim. |
| `bounded-extract` | 98 | Bounded survey headings/paragraphs only, generally 600–650 characters (AWS up to 1,300); no later persisted per-page review. |
| `headings-only` | 1 | Headings/references without paragraph text; only AWS Training retains this status. |
| `non-fenced-reviewed` | 32 | Five MSSQL, nine DevOps and 18 AD CS pages with persisted reading of non-fenced prose/lists/tables through the end. Includes sparse articles and the navigation-only ESC catalog; does not imply substantive depth. |
| `service-review` | 17 | The seven AWS and ten Azure pages explicitly identified in the cloud guide's three gap matrices, with non-fenced reading and service-specific evidence/prerequisite synthesis. Other catalog links do not qualify. |
| **Total** | **166** | **Inventory complete; article review partial.** |

**Precedence is per page:** the later persisted cloud/platform/directory review wins
over its survey or initial-selection status. Six of the initial 24 selections (two
MSSQL, two DevOps and two AD CS) were subsequently reviewed, leaving 18 with the
`initial-selected` label. Lambda's service review supersedes its earlier
`headings-only` survey label. Unpersisted attempts do not upgrade any page, and extra
surveyed prerequisite sections do not establish full-page review. No status means
fenced examples, images, linked research, vendor assertions or techniques were validated.

The [offline Node validator and in-memory regression tests](../scripts/validate-iatt-inventory.cjs)
check all 166 URLs, exact domain/status counts, uniqueness, canonical spelling/case,
the independently pinned URL-set digest, and per-page evidence against the canonical
guides and initial selection. Run the script normally for validation or with `--test`
for positive/negative fixtures. It uses Node built-ins and local reads only: no network,
subprocesses, file writes or source-example execution. These checks validate recorded
documentation consistency, not whether historical reading occurred or claims are correct.

## Inventory versus review

The public sitemap/navigation survey identified **166 canonical in-scope pages**:

| Domain | Indexed pages | Substantive review recorded in this integration |
|---|---:|---|
| Requested methodology | 3 | Three selected guides summarized previously |
| Redteam | 23 | Six selected sources; other 17 only bounded extracts |
| AWS | 13 | IAM selected previously; seven additional service articles below |
| Azure | 22 | Access/token selected previously; ten additional articles below |
| IBM Cloud | 2 | Both selected previously; introductory sources, not a complete benchmark |
| Command-control | 5 | Mythic selected previously; four bounded extracts only |
| Containers | 2 | Both selected previously |
| Databases | 5 | All five MSSQL articles: non-fenced prose/lists/tables reviewed |
| DevOps | 9 | Landing article and all eight descendants: non-fenced prose/lists/tables reviewed |
| Cheatsheets | 10 | Network discovery selected previously; other nine bounded extracts only |
| Active Directory | 72 | ACL/ACE selected previously; all 18 certificate-service pages reviewed as described below; other 53 bounded extracts only |
| **Total** | **166** | **Partial; not 166 fully reviewed articles** |

The earlier survey returned HTTP 200 and matching canonical links for all 166 pages.
The whole sitemap has 169 URLs; homepage, disclaimer and the unrequested Vulnerability
Reports methodology page were excluded. DevOps includes its substantive landing article;
strict descendants excluding that landing article total 165. Availability was checked
on 2026-09-09, not continuously. Sitemap SHA-256:
`d909493d0ea7c4df19bc15d172199dc98a56c3e252c66e2c822fb54a114931e5`.

The existing [18-path coverage manifest](../conf/skills/internal-all-the-things/references/coverage.json)
is the **initial 24-source selection**, not the 166-page survey or a completion counter.
Of the remaining 142 pages, the initial survey read 140 bounded extracts (typically
600–650 characters) and only headings/references for AWS Lambda and Training.
The subsequent reviews below supersede those shallow statuses for their named pages.

## Subsequent reviews incorporated

- [Cloud guide](../conf/skills/iatt-cloud-review/SKILL.md): AWS Cognito, EC2, S3,
  SSM, DynamoDB, Lambda and metadata; Azure Key Vault, Storage Blob, Application Proxy,
  Intune, Runbook, Web Apps, Container Registry, deployment templates, AD Connect and
  Conditional Access. Seventeen additional article reviews, with service-specific
  evidence and prerequisite matrices. Other AWS/Azure leaves remain survey-level.
- [Platform guide](../conf/skills/iatt-platform-review/SKILL.md): five MSSQL pages
  (audit checks, command execution, credentials, enumeration, linked database); nine
  DevOps pages (overview, Azure DevOps, Buildkite, CircleCI, Drone, GitHub Actions,
  GitLab CI, package managers, secrets enumeration). The raw overview path is
  `docs/devops/README.md` in upstream, not `docs/devops.md`.
- [Directory guide](../conf/skills/iatt-directory-review/SKILL.md): 18 pages read
  directly during recovery: `ad-adcs-certificate-services`, `ad-adcs-esc`,
  `ad-adcs-esc01` through `ad-adcs-esc15`, `ad-adcs-golden-certificate`.
  All content outside fenced code blocks was inspected, including tables/lists and
  source limitations; no code blocks, embedded images or linked research were validated.
  Eight original grouped control rows distinguish enrollment, delegation, PKI ACLs,
  mapping, endpoint protection, signing-key custody, issuance policy and patching.

Counts overlap with the initial selection: do not add 24 + 17 + 14 + 18 as unique pages.
The AD review recovered after a delegated fetch failed; direct HTTPS succeeded. Two
earlier silent delegated attempts did **not** persist a redteam/directory expansion.
This ledger does not count those attempts as work completed.

## Remaining work

- Complete full article review for the remaining redteam/C2, directory lifecycle,
  trusts/delegation/deployment, cheatsheets and AWS/Azure survey-level leaves.
- Check patch-sensitive and broad source assertions against current vendor advisories.
  In particular, historical certificate-binding defaults, HSM signing versus export,
  and error-message interpretations are not accepted verbatim as current guarantees.
- Review images, linked research and examples only where needed and permitted; no
  substantial upstream passages or payload collections should be vendored.
- Update the [per-article inventory](iatt-article-inventory.json) and this ledger when
  new per-page review evidence persists. Keep the original 24-source selection manifest
  separate; its source count is not an expansion or completion counter.

No source review executed a target technique. Installed skill discovery, successful
tool invocation, vendor validation and demonstrated target impact remain separate checks.