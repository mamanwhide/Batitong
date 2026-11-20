---
name: azure-token-access
description: "Use when reviewing Azure/Entra access tokens, service principals, managed identities, MSAL caches, Microsoft Graph versus ARM audiences, refresh tokens, FOCI, PRT or Conditional Access evidence. Version-aware scoped validation and token hygiene, with InternalAllTheThings and Microsoft Learn references."
sources: https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-access-and-token/, https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens
---

# Azure / Entra access and token assessment

Companion to `cloud-iam-deep` and `m365-entra-attack`, not a credential harvesting
playbook. Use agent `azure` for subscription/resources and `entra-id` for identity,
consent and tenant policy. `internal-all-the-things` provides the broader topic map.

## 1. Establish the context before access

Record campaign ID, approved tenant ID, cloud environment, subscription/resource IDs,
test principal, credential provenance and allowed operations. Use an operator-provided
test identity or sanitized configuration. Do not reuse the toolbox's Azure login,
provider credentials, browser session or credentials from another campaign.

Keep all original agent restrictions: no object creation, consent grants, role changes,
device registration, policy changes or logging changes. No password spray, token/cookie
extraction, refresh-token replay or process-memory access is authorized by this skill.
Device login is only for the operator's own approved sign-in, never asking another
person to redeem a code. An external-only target does not authorize internal metadata
access, and a common Microsoft login hostname does not put every tenant in scope.

## 2. Classify the artifact and authority

| Artifact/context | Questions to answer | What it does NOT prove |
|---|---|---|
| Delegated access token | Issuer, tenant, audience, subject, client, scopes and validity interval? | A scope alone is not tenant admin or arbitrary user access. |
| App-only service principal | Correct app/object/tenant mapping, application permissions and resource ACL/RBAC? | App authentication is not a delegated user session. |
| Managed identity | System/user-assigned identity, owning workload, resource audience and assignment scope? | Workload execution or a token alone is not subscription control. |
| Refresh token / FOCI | Approved client's documented family behavior, consent and policy context? | Renewal or family membership alone is not MFA bypass or escalation. |
| Primary Refresh Token (PRT) | Broker, platform, device state and binding/protection configuration? | PRT presence or an MFA claim alone is not replayability or CA bypass. |
| ID token | Which client authenticated the user, with which issuer/audience? | An ID token is not an API access token. |

If a supplied access token is a readable JWT, inspect only locally and retain a
redacted summary of `iss`, `tid`, `aud`, `oid`/`sub`, `appid`/`azp`, `scp`, `roles`,
`iat`, `nbf`, `exp` when present. Claims vary by token version and resource; not all
access tokens are readable JWTs. Refresh tokens and PRTs must be treated as opaque.
Decoding is not signature validation or proof that an API accepts the token. Do not
upload live tokens to jwt.ms, online decoders, third-party endpoints or model context.

## 3. Separate identity, management and data planes

- Microsoft Graph, Azure Resource Manager, Storage and Key Vault have distinct resource
  audiences. Public-cloud examples are `https://graph.microsoft.com`,
  `https://management.azure.com/`, `https://storage.azure.com/`, and
  `https://vault.azure.net`; verify the actual API's expected identifier/token version.
  Sovereign clouds and custom APIs need their own documented endpoints/audiences.
- OAuth v1 `resource` and v2 `scope` are not interchangeable parameters. A v2
  `/.default` request refers to configured permissions; it does not grant new consent.
- Entra directory roles are separate from Azure RBAC. Management-plane resource
  visibility is separate from data-plane access. Key Vault management visibility does
  not demonstrate permission to read secrets. An app-only token cannot use Graph `/me`.
- Use least privilege. Do not copy broad `Group.ReadWrite.All` or other write scopes
  from examples for a read-only context check. Authentication through a known first-party
  client ID does not guarantee access or bypass Conditional Access.

## 4. Version and platform checks

| Upstream topic | Local interpretation before use |
|---|---|
| AzureAD PowerShell / Azure AD Graph | Treat examples as legacy; prefer current Microsoft Graph tooling and verify migration guidance. Do not infer an installed module or a working retired endpoint. |
| Azure CLI cache | CLI 2.30.0+ uses MSAL and no longer generates the old `accessTokens.json`. Microsoft documents encrypted cache/service-principal entries on Windows and plaintext on Linux/macOS. Assess permissions on an approved test profile, not by dumping caches. |
| Graph / Az PowerShell | Check installed module version and token parameter types; Graph `Connect-MgGraph -AccessToken` uses SecureString in current tooling. Do not stringify secrets for logging. |
| App Service / Functions identity | Current documented local endpoint uses `IDENTITY_ENDPOINT`, `X-IDENTITY-HEADER` from `IDENTITY_HEADER`, and API version `2019-08-01`. Older MSI examples are not interchangeable. Never expose token output in an HTTP function response. |
| VM managed identity | VM IMDS is a different interface from App Service. Consult the matching platform documentation; do not probe the Batitong host's metadata endpoint. |
| Refresh tokens / FOCI | Client family behavior is not universal. Check current client support, consent, tenant policy and token protection. Do not embed or brute-force a fixed list of first-party application IDs. |
| PRT | Microsoft currently documents a 90-day lifetime with renewal during active use; do not assume a universal 14-day inactive rule. Platform, broker, device binding and policy matter; historical TPM claims are not universal guarantees. |

## 5. Bounded validation and negative controls

1. First review redacted identity/configuration metadata. If active validation is allowed,
   propose one documented read of a known approved canary resource with the test identity.
   State expected permission and response before the request; use the MCP execution path.
2. Independently verify the destination tenant/resource. Do not forward Authorization
   headers across redirects or query unrelated subscriptions. Avoid broad user/mail/file
   listing and stop at the minimal proof; no real user data collection.
3. Compare with an expected-denied test identity/request where authorized. An owner
   reading their own canary proves access, not an authorization vulnerability.
4. Capture UTC time, resource/API version, redacted request/response, principal alias,
   request/correlation ID, expected result and observed result. Never persist the full
   token, client secret, cookie, identity header or private key in evidence.
5. A 200 token response proves issuance only. A 200 containing an authorization-failure
   body or `data: null` is not successful data extraction; interpret the API contract.
   A 401/403 may reflect expiry, wrong audience, missing permission, CA or networking;
   use the actual error and approved sign-in logs rather than guessing or spraying.
6. A denied canary read disproves that specific access claim, not all permissions.
   Record throttling/challenge/denial and stop instead of trying alternate clients to
   evade policy. Observe engagement limits; this text does not enforce runtime budgets.

## 6. Finding and remediation handoff

Return: scoped identity/resource map; artifact class; tool versions; source URLs;
expected-versus-observed authorization; minimal sanitized proof; untested assumptions;
stop reason; remediation. Use `triage-validation` and `evidence-hygiene` before pushing.

For a confirmed issue recommend the specific least-privilege correction, removal of
unnecessary grants, secure cache/file permissions, workload identity isolation, or
appropriate token/session protection. Credential rotation, session revocation and
tenant changes belong to the owner-approved remediation process, not this assessment.
Normal refresh behavior, token issuance, an MFA claim or a public client ID is not by
itself a security finding. FOCI/PRT research links are context, not instructions to steal
tokens, register devices or establish persistence.

## References and provenance

Original local synthesis; no upstream command collection is vendored. Reviewed
2026-09-09: IATT access/token page and Microsoft MSAL, PRT and App Service guidance.
Other official links below support follow-up verification, not a claim of runtime testing.
Credit: **Swissky (swisskyrepo) and InternalAllTheThings contributors**; **Microsoft Learn**.
Upstream licensing caveat: see `internal-all-the-things`; public availability is not
permission to redistribute its contents. Recheck versions and sources at use time.

- [InternalAllTheThings: Azure access and tokens](https://swisskyrepo.github.io/InternalAllTheThings/cloud/azure/azure-access-and-token/)
- [Microsoft: access tokens](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens)
- [Microsoft: MSAL-based Azure CLI](https://learn.microsoft.com/en-us/cli/azure/msal-based-azure-cli)
- [Microsoft: Graph PowerShell authentication](https://learn.microsoft.com/en-us/powershell/microsoftgraph/authentication-commands)
- [Microsoft: client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
- [Microsoft: App Service managed identity](https://learn.microsoft.com/en-us/azure/app-service/overview-managed-identity)
- [Microsoft: VM managed identity](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/how-to-use-vm-token)
- [Microsoft: Primary Refresh Token](https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token)
