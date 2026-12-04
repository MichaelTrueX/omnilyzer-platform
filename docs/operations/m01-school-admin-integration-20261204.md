<!--
File: docs/operations/m01-school-admin-integration-20261204.md
Purpose: Record the joined M01/S03 administrator contract, actual DEV
         test evidence, exact dependencies and remaining activation conditions.
Related: services/identity/identity_bff/{school_admin,school_admin_views,views}.py;
         services/identity/config/{settings,urls}.py;
         services/identity/tests/{test_school_admin,run_school_admin_pg16}.py;
         docs/adr/0003-keycloak-bff-and-native-authentication.md.
-->

# M01 STR-015 school administrator integration

## Current result, 4 December 2026

**Joined source implementation and synthetic PostgreSQL/Django validation
complete. Default OFF. No live feature activation or real school provisioning.**

M01 owns the existing confidential Python BFF integration; S03 owns the
database implementation in [PR389](https://github.com/MichaelTrueX/SHSLearningStudio/pull/389).
The [latest S03 handoff](https://github.com/MichaelTrueX/SHSLearningStudio/blob/309626ca67cc1fa0b918fa49bb5a85d555a2d555/docs/sumlaude/str015/S03-STR015-NATIVE-CURRICULUM-HANDOFF.md#4-december-2026-database-bound-administrator-identity-and-operation)
supersedes M01's initial independent SQL review candidate and the earlier
actor-supplied adapter. The overlapping M01 SQL candidate is removed; never
install it. No applied migration108-110 is amended or replayed.
During integration S03 renamed its unapplied migration111 to 116, leaving the
Git blob identical and reserving 111-115 for the guardian/calendar lineage.
The persistent joined DEV lineage still requires target-ledger verification
and the missing formative108 prerequisite before 116 can be installed.

Exact inputs:

- Omnilyzer main: `0a11c9475c94a819cd6b9464dc9b25075fb9d68d`.
- Prior M01 PR320 source: `57da95cf29af2a1306efdd80cd3c73d680c3bee0`.
- S03 PR389: `309626ca67cc1fa0b918fa49bb5a85d555a2d555`.
- S03 migration116 Git blob: `397b2880c3e64944a7779c21b39875351dca09dc`.
- Extracted exact SQL116 administrator block SHA256:
  `a42c957b71062228332a320f1a5b4000a7863a2fe583baa911a0d9284572087a`.

[Canonical platform Issue238](https://github.com/MichaelTrueX/omnilyzer-platform/issues/238)
records ownership. [ADR0003](../adr/0003-keycloak-bff-and-native-authentication.md)
remains accepted: server-held encrypted OAuth credentials, opaque Secure
HttpOnly host-only cookie, PostgreSQL sessions, exact Origin and session CSRF.
No localStorage/bearer migration, new IdP, learner role inference, framework,
JavaScript service or dependency is introduced.

## User journey and HTTP contract

A signed-in account with a separately reviewed, active S03 adult administrator
binding and actual school membership can select one organization/programme.
Known minor/guardian learner states are denied. Learner admission is not an
administrator credential, and no real adult status is inferred from login.

Both new POST routes require exact HTTPS app.sumlaude.com, the existing Django
session cookie, exact Origin and the masked token from GET /auth/csrf in
X-CSRFToken. No actor, role, identity or trusted authorization assertion is
accepted from browser data. Resource UUIDs select scope only.

| Route | Contract |
| --- | --- |
| POST `/auth/school-admin` | Exactly organizationId and programId. Refresh/verify the same OIDC identity, obtain the existing S03 capability, rotate session key/CSRF; return schoolAdmin, csrfResetRequired, expiresAt. |
| POST `/api/valoria/school-admin/organizations/{organizationId}/programs/{programId}/curriculum` | Strict existing status/create/publish/adopt/upgrade request. Return only the validated operation result. |

Fetch a fresh CSRF token after activation/refresh. Successful application
responses are private/no-store JSON. Existing middleware rejection formats
remain unchanged. No OAuth token, admin secret or digest reaches browser JSON.

## S03 database and session contract

Use the **same dedicated restricted PostgreSQL login** for issue, resolve,
execute and revoke, because SQL116 binds the session digest to session_user.
No separate M01 issuer role or second session schema exists. A 32-byte random
server-held secret is encrypted in the existing Django session; SHA256 digest
as lower-case hex is supplied to S03. The full verified issuer/subject is
retained server-side for exact revocation, including failure compensation.

| Function in sumlaude_auth | Arguments |
| --- | --- |
| issue_school_admin_session | issuer, subject, digest, org UUID, program UUID, expiry |
| resolve_school_admin_session | digest, issuer, subject, org UUID, program UUID |
| execute_school_admin_curriculum | same scope, action, JSONB payload, proof |
| revoke_school_admin_session | digest, issuer, subject |

BFF selects `sumlaude_curriculum_admin_api` using SET LOCAL ROLE within a
single READ COMMITTED transaction and checks actual role/login/table/column
privileges. S03 independently checks role memberships, raw access,
database/schema privileges and temporary objects. The operation resolves and
locks the current actor, signs the existing SQL110 proof, calls the SQL116
gateway, validates its JSON response, rechecks expiry/authority, then commits.
SQL116 resolves again before/after SQL110. Direct old SQL110 wrapper execution
is not granted to the dedicated capability. A missing binding is denied.

The exact five payloads/HMAC scopes match the S03 handoff, including
deterministic UTF8 changesText, stable create operation ID nonce, and null
overlay for adoption. No client actor is trusted. The current Python status
projection accepts nullable effectiveFrom as allowed by SQL109.

BFF holds the actual Django session row lock across session writers, including
CSRF/middleware persistence. Old POSTs and delayed GET/outer middleware saves
cannot restore stale CSRF. Logout, provider rejection, replacement and learner
admission transitions revoke the admin capability. Before a revocation attempt,
the local context is explicitly persisted as blocked so an unsuccessful
revocation cannot allow old admin access through BFF once the product DB
returns; the exact scope is retained for a retry. If identity DB persistence
itself fails, the request fails, and independent session expiry still bounds
the remaining exposure. No guarantee of instantaneous remote IdP revocation
or cross-database atomic commit is made.

Failed final identity-session save/commit compensates new admin issuance and
discards the success cookie. Session lifetime remains at most 600 seconds
and may not outlive the identity deadline or S03 binding expiry.

## Configuration and operation

| Setting | Requirement |
| --- | --- |
| SUMLAUDE_SCHOOL_ADMIN_ENABLED | Defaults to 0. Exact 0/1 only. |
| SUMLAUDE_SCHOOL_ADMIN_DSN | One separately provisioned restricted login, not the learner issuer. |
| SUMLAUDE_SCHOOL_ADMIN_KEY_HEX | Separate 32-byte server-only SQL110 HMAC key; lower-case hex. |
| OIDC_ISSUER | Exact existing Omnilyzer issuer when enabled. |

SQL116 owns schema and privileges; do not install the deleted M01 SQL
candidate or provision the former M01-specific issuer DSN. S03 DBA/security
review must accept the actual dedicated login, key custody and adult binding.
No secrets, login, membership or actual identity have been created.

## Actual validation

Executed as unprivileged omnigpt on omnilyzerdev, in the existing isolated
M01 worktree. The previous 15-test integration used the obsolete M01 SQL
candidate; **the following joined evidence supersedes it**.

| Check | Observed result |
| --- | --- |
| Final focused regression | 127/127 passed (21 new browser/input cases plus existing identity/adult/guardian/formative/canonical-host modules). |
| Real PostgreSQL16.15 joined tests | 17/17 passed, exit0, including all five actions, denied old wrappers, consumed digest, different dedicated login, missing/revoked adult declaration, and transaction/replay/expiry negatives. |
| Race tests | Actual session/link/user/member/school/program/legacy-role locks and expiry rollback. |
| Django persistence | Actual real DB final-save and deferred COMMIT failures revoke newly issued admin capability; stale CSRF tests passed. |
| Local failure behavior | Failed provider-refresh revocation leaves blocked local context; retry logout succeeds once the mocked DB becomes available. |
| Cleanup | Disposable PG16 cluster stopped and removed. |

M01 harness uses the exact pinned SQL109/110 and **exact administrator block**
from SQL116 in the existing reduced synthetic schema. It does not substitute
a rewritten admin resolver. The fixture's legacy shs_app NOLOGIN grants
are removed to reflect the standalone runtime. The full SQL116 learner-preview
migration and CURRENT35 production-like chain are S03's separate evidence.
Keycloak and the old learner issuer are mocked in M01 HTTP scenarios; the
admin SQL, restrictions, Django sessions, CSRF, locks, effects and rollback
are real. These are joined synthetic results, not independent acceptance or
real DEV login/UAT. Prior broad-suite run had two unrelated PermissionErrors
in unchanged optional offhost-backup CLI tests and one skip; a fully green
broad suite is not claimed.

Reproduce using the existing pinned identity requirements and verified
PostgreSQL16.15 runtime:

```bash
# From services/identity:
python -m unittest discover -s tests -p test_school_admin.py -v
# From repo root:
python services/identity/tests/run_school_admin_pg16.py \
  --postgres-bin /absolute/path/to/postgresql/16/bin \
  --source-root /absolute/path/to/pinned/s03-inputs
```

The harness accepts only the unprivileged DEV hostname and a private fresh
socket-only cluster. It has no DSN argument targeting existing services.

## Remaining delivery conditions

1. Obtain focused independent review of the actual joined M01/S03 changed
   trust boundary; no self-approval. Reuse unchanged accepted learner evidence.
2. S03 DBA/QA verifies the actual target schema and restricted login/key
   provisioning; use existing review and release paths, no parallel schema.
3. M01 owns safe private DEV activation of the exact accepted sources;
   S01 owns integration of the browser UI/routing with the documented endpoints.
   Demonstrate real Keycloak login, administrator authorization, persistence,
   logout and cross-school denial with an approved adult school administrator.
4. Obtain explicit exact-scope PROD approval and preserve immutable release,
   readiness and rollback controls. No source merge or live SQL is authorized
   solely by this source delivery.

The general localStorage preference conflicts with the accepted ADR. Preserve
current login behavior rather than interpreting continuation as permission
to migrate credential storage. This is not an authentication architecture
change.
