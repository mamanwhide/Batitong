---
name: hunt-gws
description: Google Workspace (GWS / former G Suite) red-team attack chain — the identity-and-collaboration plane behind a company's Gmail/Drive/Docs. Covers tenant fingerprinting (MX/SPF/DKIM, SSO), user/domain enumeration, the CROWN-JEWEL Service-Account Domain-Wide Delegation (DWD) impersonation chain (leaked SA JSON + `sub` claim -> Admin SDK / Gmail / Drive as ANY user), over-scoped OAuth / Marketplace consent-phishing, Apps Script web-app abuse, Admin SDK directory dump, GCP<->Workspace pivot, OAuth token/cookie theft, and mail-rule persistence. Use when recon shows Google-hosted mail (MX google.com), Google SSO (accounts.google.com), a leaked Google service-account JSON, or the target uses Workspace/Gmail/Drive.
sources: google-workspace-admin-docs, google-oauth-docs, gcp-iam-docs, hackingthe.cloud, GCPloit, GHOSTTON, delegate-abuse-research
report_count: 0
focus_aliases: gws, google-workspace, gsuite, workspace
chip_axis: tech
chip_label: Google Workspace (GWS)
chip_value: gws
chip_modes: redteam
---

## Crown Jewel Targets

Google Workspace holds a company's email, documents, and identity. The single highest-impact primitive is **Domain-Wide Delegation (DWD)**: a service account (usually a *GCP* one) granted DWD can impersonate ANY user in the Workspace domain and read their Gmail/Drive or drive the Admin SDK — full-tenant compromise from ONE leaked JSON key.

**Highest-value objectives:**
- A leaked/accessible **service-account JSON with DWD** → impersonate `admin@target.com` or any exec → read mail, Drive, dump the directory.
- **Super-admin** account (via password-spray, token theft, or DWD to an admin) → Admin Console (`admin.google.com`), reset MFA, create users, set org-wide mail forwarding.
- **Over-scoped OAuth / Marketplace app** → offline access to user Gmail/Drive without a password (consent phishing).
- **Apps Script web app** running as the owner → data access / injection under the owner's identity.

## Fingerprint — is the target on Google Workspace?

```bash
# MX -> Google is the strongest signal
dig +short MX target.com          # -> aspmx.l.google.com / alt*.aspmx.l.google.com / googlemail
dig +short TXT target.com | grep -i 'spf'   # include:_spf.google.com
# SSO / login surface
curl -s "https://accounts.google.com/.well-known/openid-configuration" | jq .issuer
# Workspace login hint (domain uses Google SSO)
curl -si "https://www.google.com/a/target.com/ServiceLogin"     # 200/302 => Workspace domain
# Apps Script web apps (unlinked, crawler-missed)
#   https://script.google.com/macros/s/<DEPLOY_ID>/exec
```
Signals: MX = `*.aspmx.l.google.com`; SPF `include:_spf.google.com`; SSO redirect to `accounts.google.com`; `admin.google.com` reachable for the org; Google Sites / `sites.google.com/target.com`.

## User & Domain Enumeration

```bash
# Domain is a Workspace tenant? (unauthenticated)
curl -si "https://www.google.com/a/target.com/ServiceLogin?continue=https://mail.google.com"
# Account existence (rate-limit + captcha aware — do NOT spray blindly)
#   GHOSTTON / o365creeper-style google enum: check accounts.google.com/_/signin/sl/lookup
# Harvest valid users from OSINT first (LinkedIn, breach corpus, hunter.io) -> firstname.lastname@target.com
```
Enumerate GENTLY — Google applies aggressive lockout + CAPTCHA. Prefer OSINT-derived user lists over active enumeration.

## Attack Surface & Chains

### 1. Service-Account Domain-Wide Delegation (DWD) — the crown jewel
A GCP service account with DWD enabled + Workspace API scopes can mint an OAuth token AS ANY user by setting the JWT `sub` (subject) to the victim's email.

```python
# Requires: a leaked SA JSON (from a public bucket, repo, JS bundle, APK, or GCP compromise)
from google.oauth2 import service_account
SCOPES = ['https://www.googleapis.com/auth/admin.directory.user.readonly',
          'https://www.googleapis.com/auth/gmail.readonly',
          'https://www.googleapis.com/auth/drive.readonly']
creds = service_account.Credentials.from_service_account_file('sa.json', scopes=SCOPES)
# THE abuse: impersonate an arbitrary domain user
victim = creds.with_subject('ceo@target.com')
# Now build('admin'|'gmail'|'drive', credentials=victim) reads that user's data
```
- Enumerate whether a held GCP SA has DWD: check the SA in the GCP console / `gcloud`, or just TRY minting a token with a `sub` — a 200 with an access token = DWD is on.
- Impact: read the CEO's Gmail/Drive, dump the whole directory via Admin SDK (`users().list(customer='my_customer')`). This is a full-tenant read.
- Tools: **GCPloit** (GCP→Workspace privesc), custom `google-auth` scripts, DWD-abuse PoCs.

### 2. Admin SDK / Directory abuse (with an admin or DWD-admin token)
```
GET https://admin.googleapis.com/admin/directory/v1/users?customer=my_customer   # dump all users
GET .../admin/directory/v1/groups        # groups + membership
GET .../admin/directory/v1/users/<id>/tokens   # 3rd-party OAuth tokens per user
```
Also: list users WITHOUT 2SV, disabled accounts, super-admins; org-unit structure; mail-routing / compliance rules.

### 3. Over-scoped OAuth / Marketplace apps (consent phishing)
- Third-party OAuth apps installed domain-wide with broad scopes (`gmail.readonly`, `drive`) = standing access without a password.
- Consent-phishing: register an OAuth app, send the victim a real Google consent URL for `offline` `gmail.modify`/`drive` scope; on approval you get a refresh token → persistent mailbox access (no MFA prompt afterwards).
- Admin check: `Admin Console > Security > API controls > App access control` — unrestricted third-party access is the finding.

### 4. Apps Script web apps
- Deployed web apps at `https://script.google.com/macros/s/<id>/exec` often run **as the owner** ("Execute as: Me") with "Anyone" access → an unauthenticated request runs code with the owner's Drive/Gmail scope.
- Look for parameter handling (`e.parameter.x`) flowing into `SpreadsheetApp`/`UrlFetchApp`/`eval`-like sinks → injection / SSRF / data access as the owner.

### 5. GCP ↔ Workspace pivot
- A compromised GCP project SA with DWD bridges cloud→identity (see chain #1). Conversely, a Workspace super-admin can often reach GCP org resources.

### 6. Persistence (red-team, bounded/canary only)
- Gmail **filters / forwarding rules** on a compromised mailbox (silent exfil).
- **App passwords** / OAuth refresh tokens survive password resets.
- A rogue **service account key** or a new OAuth app with domain-wide scope.

## Validation Discipline (before you report)
- DWD impersonation = show an Admin SDK `users.list` count OR a redacted read of a SPECIFIC other user's Drive/Gmail metadata obtained via `with_subject(victim)`. A token mint alone is `confirmed`; reading another tenant user's data is `exploited`.
- Consent-phishing = demonstrate the refresh-token grant on a TEST account you control, not a real employee.
- CANARY/marker data only — never read or exfiltrate real employee PII beyond the minimum needed to prove impact; redact.
- A leaked SA JSON that has NO DWD and NO useful GCP role is `suspected` (info) until you prove what it grants (hand to `cloud-iam-deep`).

## Related Skills & Chains
- **`cloud-iam-deep`** — a leaked SA JSON: first map its GCP IAM, THEN test DWD here. Chain: public bucket → SA JSON → `cloud-iam-deep` (GCP roles) + `hunt-gws` (DWD) → full tenant.
- **`hunt-cloud-misconfig`** — public GCS bucket / JS bundle is where the SA JSON usually leaks.
- **`m365-entra-attack` / `okta-attack`** — the Microsoft/Okta equivalents; a target may run more than one identity fabric.
- **`hunt-oauth`** — OAuth consent-phishing + redirect_uri mechanics for chain #3.
- **`phishing-initial-access`** — pretext + consent-grant delivery.
