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


## Separate DEV realm startup option | 5 December 2026

Use the existing private Keycloak provider and the separate issuer
`https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-school-admin-dev`
for the dedicated school administrator pilot. The application source is
`830f0d5abbf253b604fe404d086ba9ef2fad3c45`. The private client remains
`sumlaude-school-admin-dev`, with PKCE S256 and the single callback
`https://school-admin-dev.localhost:18444/auth/callback`.

The source-only renderer
[`services/identity/ops/render_school_admin_dev_realm.py`](../../services/identity/ops/render_school_admin_dev_realm.py)
produces the credential-free startup document
`omnilyzer-school-admin-dev-realm.json` for Keycloak's standard
read-only import directory. The client and three synthetic users are disabled.
S03 school authority remains off until its separate verification and approval.

Use the existing provider Compose followed by the
[baseline overlay](../../services/identity/ops/school_admin_dev_baseline.compose.review.yaml)
to observe the existing realm without import. For the second phase,
append the [pilot import overlay](../../services/identity/ops/school_admin_dev_realm.compose.review.yaml)
as the last file. It adds only the disabled pilot realm mount. Do not
use the import overlay directly with the base Compose. See the local
qualification plan below for validated scope and receipt checks.

A disposable Keycloak 26.7.2 and PostgreSQL 16.15 test imported the separate
realm and verified signed logins in both realms. It also verified that the
existing synthetic realm kept its signing keys and subject during the import.
A repeat startup preserved both identities and both sets of signing keys.
Keycloak skips realm startup imports when that realm already exists. If the
dedicated name is present on the target, pause the install and reconcile the
existing identity before approving a configuration change.

For persistent DEV, review the exact Keycloak image, existing database
volume, private route and original provider configuration before running any
startup change. Record a restorable PostgreSQL checkpoint and confirm the
current input realm identity. After separately authorized installation, verify
both live issuers and the original realm's existing signing keys before any
school administrator client activation. Receive the authorized session-store
DBA readback and provision the restricted Django session store under its
existing reviewed procedure. M01 and S03 then verify the three synthetic
subjects on the permanent issuer before Phase B. This entry records a candidate
and laboratory evidence. It grants no deployment or realm activation authority.

The December 4 entries below refer to the earlier shared-issuer candidate.

### Local rollback checkpoint for stopped private DEV Keycloak

[The private DEV checkpoint operator](../../services/identity/ops/keycloak_private_dev_checkpoint.py)
has separate plan, rehearsal and capture commands. The plan binds the local
host, the existing stopped volume, base Compose bytes, the current pinned
PostgreSQL image and the exact operator file. The rehearsal creates its own
synthetic PostgreSQL volume and checks a real networkless recovery.

Persistent capture is a separate local root operation tied to the approved
plan SHA256 and an installed root-only operator. Require an exclusive
maintenance interval with the provider stopped and no other volume consumer.
The operator checks native clean shutdown, reads the existing volume through
a read-only mount, and stores the archive in root-only local custody. It tests
recovery in an isolated scratch volume against the original realm name. A
verified receipt includes the archive SHA256. Preserve a failed attempt directory
without a verified receipt for the authorized operator to examine. A failed
attempt requires a fresh approved decision before another capture. Review the
receipt before any private provider import. This checkpoint does not establish
TLS, verify live signing keys or authorize Keycloak activation.

## Current result, 4 December 2026

**Joined BFF source and synthetic PostgreSQL/Django validation complete.
S03 Phase A restricted unbound DEV transport is now installed and verified.
Provider qualification remains HOLD. BFF and school administration remain
inactive, with no real school provisioning.** See the current final section;
earlier target plans below are historical.

M01 owns the existing confidential Python BFF integration; S03 owns the
database implementation in [PR389](https://github.com/MichaelTrueX/SHSLearningStudio/pull/389).
The [latest S03 handoff](https://github.com/MichaelTrueX/SHSLearningStudio/blob/309626ca67cc1fa0b918fa49bb5a85d555a2d555/docs/sumlaude/str015/S03-STR015-NATIVE-CURRICULUM-HANDOFF.md#4-december-2026-database-bound-administrator-identity-and-operation)
supersedes M01's initial independent SQL review candidate and the earlier
actor-supplied adapter. The overlapping M01 SQL candidate is removed; never
install it. No applied migration108-110 is amended or replayed.
During integration S03 renamed its unapplied migration111 to 116, leaving the
Git blob identical and reserving 111-115 for the guardian/calendar lineage.
The persistent joined DEV lineage has now received the separately approved 108/116 schema-only operation. See the actual target preflight below.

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
returns; the exact scope is retained for a retry. If identity DB persistence itself fails, the request fails, but both independent remote revocations are still attempted. Neither failure skips the other; bounded session expiry still limits exposure if the stores are unavailable. No guarantee of instantaneous remote IdP revocation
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
| Final focused regression | 130/130 passed (24 new browser/input cases plus existing identity/adult/guardian/formative/canonical-host modules). |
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

## CodeRabbit review and corrections (4 December 2026)

The configured external automated review of fc2fd7aac8701a71415e7215deabc8e6956b2a31
returned 12 findings: one major and eleven minor. All twelve were assessed
against the actual source and addressed in the same PR:

- Both independent administrator and learner revocations are attempted, even
  if the other fails. A failed identity-session marker save still attempts
  both revocations and returns controlled 503, not a false logout success.
- Explicit Django UpdateError handling and sanitized phase/SQLSTATE diagnostics
  avoid unhandled errors or disclosure of private parameters.
- Disposable QA: exact PG16.15 token, safe socket path alphabet, clean inherited
  PG environment, actual transport and data-directory check, direct tracking
  and bounded shutdown of the owned postmaster; preserve failed startup logs.
- Race QA: always release/join workers and restore shared scope, schedule
  expiry after confirmed advisory wait with bounded test-only timeout, check
  independent overlay/audit counts in addition to receipts, and prove the
  actual deferred COMMIT trigger fired using a nontransactional sequence.

Final developer-run evidence: 130/130 focused regression tests (24 direct
school-admin cases), 17/17 real PG16 integration tests on the verified
SQL116 administrator block, clean disposable shutdown. The prior broad
suite limitation remains. This is not independent acceptance of the new
commit; the review findings and developer remedies are separate evidence.

## Actual persistent DEV prerequisite and read-only preflight

[S03 recorded the authorized schema-only 108/116 install](https://github.com/MichaelTrueX/SHSLearningStudio/pull/389#issuecomment-7400466047)
on truexdevelopment, exact S03 HEAD 792c1d371bb94725abbd804b19fc4d8c946ab2c2.
SQL116 and the four-function contract remain byte-identical. Existing
schema-only approval does not authorize a new credential, identity or route.
Do not replay 108/116.

M01 independently checked the actual target using metadata-only Docker
inspect and an explicit read-only PostgreSQL transaction. Observed:

- Existing container sumlaude-s03-dev-pg16, exact ID
  20a599bfa4c606f4199b904a0d8be888ca5da3f32c0a6dbc957df10bddee54a6,
  volume sumlaude-s03-dev-pg16-data, running, network none, zero host ports.
  Only existing database volume and secret-file mounts; no host socket mount.
- sumlaude_learning, PostgreSQL 160015, actual Unix-domain owner connection,
  unix_socket_directories=/var/run/postgresql, listen_addresses=* inside
  the network-none container. Both existing local HBA rules use peer.
- Existing sumlaude_curriculum_admin_api is NOLOGIN, NOINHERIT,
  NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE, NOCREATEDB, NOREPLICATION.
  Zero role memberships and no database TEMPORARY/CREATE privilege.
- Zero users, organizations, programmes, school-admin bindings/sessions and
  curriculum HMAC keys. Proposed dedicated DEV BFF login absent.
- No host BFF/Keycloak service or 18740/18741/18080/18443 listener.
  The prior private Keycloak DEV custody directory and prior local HTTPS QA
  fixture paths exist; discovery at 127.0.0.1:18080 returned no connection.
  No credentials were read. Host PostgreSQL listens on loopback 5432.

## Proposed single private DEV activation scope (not authorized or installed)

M01 proposes the smallest transport compatible with the installed S03 target:
co-locate the existing Python BFF test runtime with the isolated database on
the already authorized truexdevelopment DEV execution host. Keep the database
network-none with no published TCP port. The BFF must never receive Docker
socket access, sudo, owner credentials, PostgreSQL data-volume access, or
a production secret. Reuse the existing BFF and Keycloak QA mechanism, not
an independent IdP or a new product runtime.

The current container has no host socket mount. A reviewed, owner-approved
replacement of this exact container configuration with the same pinned image
and data volume plus a **dedicated local Unix socket directory mount** is
therefore proposed. No schema replay. Before replacement, verify image,
volume, target identity and full stopped-service/rollback conditions, take
a private checkpoint and verify restoration of the original configuration.
Do not expose the database volume to the application, weaken filesystem
permissions, use /proc namespace traversal, or publish a database port.
Re-attest the new container identity against the same DEV environment row
and volume; the historical consumed 108/116 receipt remains immutable.
Only a dedicated nonroot DEV BFF identity may traverse the new socket directory.

DBA provisioning contract for this exact target:

1. Proposed login sumlaude_school_admin_dev_bff has LOGIN, NOINHERIT,
   NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE, NOCREATEDB, NOREPLICATION; only
   CONNECT on sumlaude_learning and the existing NOLOGIN
   sumlaude_curriculum_admin_api membership without ADMIN OPTION.
   Never grant table/column privileges, owner/learner/identity-issuer
   memberships, TEMP, schema CREATE or old SQL110 wrapper EXECUTE.
   Use the same login for all four S03 calls. A reviewed exact local HBA
   SCRAM-SHA-256 rule and nonpublic socket custody are required. Preserve
   the existing two peer rules. Verify wrong user/password, learner role,
   direct old wrapper and raw data/key denial. If existing privileges or
   configuration do not match, stop; no general permission expansion.
2. Generate fresh DEV-only SCRAM credentials and 32-byte HMAC key once
   inside the approved operator's private process. The database owner
   installs the matching existing key row; the BFF receives only its own
   DSN and key through protected 0600 runtime custody, never Git, chat,
   command arguments, stdout, or shared learner-service configuration.
   Verify the server's password and statement/error logging behavior
   before secret-bearing operations. Reuse the existing protected
   environment-file model. A separate dedicated DEV identity-session
   database/login on existing loopback PostgreSQL owns only Django
   session storage, never S03 product authority.
3. Populate only reviewed synthetic fixtures in this empty isolated target:
   two synthetic organizations/programmes, two distinct adult admins for
   the same school (author and independent publisher), another-school or
   unbound identity for denial, and the minimum curriculum/adoption fixtures.
   Obtain their exact issuer/full subject from actual verified DEV OIDC
   accounts, not fabricated subject values or production accounts. The
   DBA-controlled identity-link insertion records synthetic-only adult
   declaration evidence, scoped memberships and short expiry; no real
   student, guardian, school, or production account is involved. Exact
   fixture IDs, SQL, HBA bytes, image/mount, receipt and cleanup plan
   must be pinned by the reviewed operator before any write.
4. Reuse the earlier real local Keycloak HTTPS QA fixture (currently
   stopped/unverified at runtime), a separately scoped confidential DEV
   client, and an exact private HTTPS product origin/callback with a
   distinct cookie host from the issuer. Verify actual TLS and PKCE/state/
   nonce, no production callback or shared secret, no certificate bypass.
   The source currently pins production app.sumlaude.com and production
   issuer; a narrowly guarded DEV-only configuration and private route
   must be reviewed before starting a real browser. Do not globally
   relax production origin/issuer validation, modify public DNS, or route
   test credentials to live login. The existing QA fixture paths alone
   are not proof of a working IdP.
5. After the same-scope independent review and explicit DEV-only operation
   authorization, verify actual private browser login, current school
   authorization, status/create/publish/adopt/upgrade with synthetic
   data, cross-school denial, revocation/logout, persistence and rollback.
   Keep PROD unchanged. On stop, disable the DEV flag, revoke synthetic
   bindings/sessions and remove access/key through reviewed recovery;
   stop the private BFF and restore original socket/container configuration
   if the transport is withdrawn. Never delete existing schema receipts or
   reuse consumed digests.

S03 DBA/QA is the existing target custodian: verify only this actual
transport/provisioning risk and supply the exact source-bound operator
packet; M01 owns the BFF-side DEV configuration and integration, S01 owns
the UI. No execution is implied by this plan. The proposed transport is a
material scope decision beyond the previous schema-only authorization.
No actual credential, key, binding, route, flag, socket mount, service,
container or PROD was changed by the read-only preflight.

## Corrected second review and isolated DEV BFF configuration

CodeRabbit's incremental review of 4142907c8dcbea559d2ef5064c551c88f3d0cb19
resolved the original 12 threads and raised five additional minor findings.
The local correction records only sanitized identity-session failure category
and SQLSTATE, preserves private database logs on a failed suite, tracks
successful revoker startup before join, refuses the next race case unless
both workers stopped and shared scope was restored, and uses a bounded
test-only pause/idle budget consistent with the lock observer's deadline.
Production transaction deadlines are unchanged.

The same PR now contains the explicit config.school_admin_dev_settings
entrypoint and config.school_admin_dev_urls route set. The DEV settings
require nonroot truexdevelopment, a separate explicit DEV approval flag,
exact product origin https://school-admin-dev.localhost:18444 and exact
existing DEV issuer
https://truexdevelopment.tail52e570.ts.net/realms/omnilyzer-dev,
client sumlaude-school-admin-dev. The private callback is /auth/callback;
successful login redirects to /school-admin/. The private host and port
are exact, not an arbitrary alternate-host allowlist.

The separate host-only Secure HttpOnly session cookie and existing
session-bound CSRF are retained. Production settings do not accept the
private origin; the normal production school-admin issuer pin is unchanged.
The private URL set excludes all learner issuance, guardian, formative,
and generic Native routes. The learner DSN is a disabled placeholder.
The DEV identity session DB and login must be m01_school_admin_dev_identity
on loopback; the S03 capability login must be sumlaude_school_admin_dev_bff
on the proposed /run/sumlaude-school-admin-dev Unix socket only. Inherited
PG environment options are rejected. These exact connection identifiers
are a proposed deployment contract, not evidence of provisioned credentials.

Final source QA, after both the five review remedies and the isolated
settings change: 134/134 focused regressions including the four dedicated
configuration/browser tests, 17/17 real PostgreSQL16.15 integration tests,
clean disposable shutdown. Final regression log SHA256
77625e1cf00905169f84da96059b987ff89db98509332d0496490a2a24ac6526;
final PG16 log SHA256
50984ec258fe0977e00ab02785a856de5b585cbd751345361de5a512e7688903.
The four configuration tests exercise actual middleware and route
resolution with mocked OIDC and DB boundaries. The real PG tests use
synthetic records and exact reviewed SQL; neither establishes real
Keycloak/browser acceptance of the intended persistent DEV target.

## Remaining delivery conditions

- Review the exact corrected source without self-approval. The prior
  schema-only 108/116 install remains accepted and must not be replayed.
- S03 DBA/QA must approve and deliver the exact socket-only target
  configuration, restricted login, synthetic bindings and key-custody
  operation already requested in PR389. The proposed private DEV settings
  now define exact application connection identifiers. No source-review
  result, provisioning authority or changed container is implied.
- On truexdevelopment, the existing DEV Keycloak custody is present but
  its listener is absent; the inspected host Python environment lacks
  Django, Authlib, psycopg and Gunicorn. Stage the pinned existing runtime
  without credentials, use the reviewed private provider/client and TLS
  setup, and activate only after the exact operation is approved.
- M01 and S01 verify the actual signed-provider browser journey, all five
  curriculum actions and cross-school/revocation/logout negatives. No
  reachable browser preview is claimed yet. PROD promotion requires
  separate explicit owner authorization.

The existing server-held token/session architecture and ADR0003 remain
unchanged. This is not permission to change production credential storage.


## Post117 private provider preparation - source-only HOLD (4 December 2026)

Migration117 is installed exactly once. S03 PR389 comment7402339968,
HEAD f64e4201660a205cdd159ef56a38c6730df2932f, records actual disposable
post117 schema restore and 8/8 grouped socket and recovery controls.
Do not replay 108/116/117. The persistent target has not received
administrator credentials, socket transport or synthetic bindings.

The bounded private Keycloak preparation candidate is
services/identity/ops/school_admin_private_provider.py, with
tests/test_school_admin_private_provider.py. Its scope is the existing
private DEV provider and volume, one new disabled confidential
PKCE-S256 client and three disabled synthetic accounts (author,
reviewer, unbound). There are no new real user accounts, privileges,
public routes or S03 data writes. Disabled accounts are not verified
OIDC subjects and must not be bound to S03 before ordinary signed
provider login verification.

Initial seven focused tests and nine unchanged provider tests passed.
The attempted actual disposable Keycloak test was rejected by the
execution safety control before running. No test container was started.
The rejection must not be circumvented or retried through another
execution mechanism. Separate non-authoring Codex source review of
initial operator SHA256 361456cf6b0d53a0692e93719056bd2eaaa96204eb9446e83d867518f02786a6
returned SOURCE REVIEW HOLD: project pin, actual volume/network binding,
realm import/preservation, inherited application roles, and exact
startup input binding. It also identified unverified Keycloak client
scope and password metadata API assumptions.

Author source corrections explicitly pin Compose project, remove realm
import/mount from the candidate startup, bind startup snapshots to
the approved plan, verify actual mounted volume/network, compare
preexisting client and user inventory, check effective roles for all
clients and password credential metadata. The corrected nine focused
tests and nine existing provider tests passed. They are offline unit
tests, not actual Keycloak API or live-provider proof.

**Live apply is hard-disabled with LIVE_QUALIFICATION_REQUIRED even
for an exact owner SHA.** No independent approval of the corrected
source, real Keycloak qualification or authority to enable it is
claimed. No generated live credentials, service, provider objects,
actual subjects, S03 binding or PROD changes. The previously reviewed
BFF implementation remains unchanged. The provider candidate is
retained in the existing draft PR as source development only. Obtain
legitimate actual provider qualification and separate review before
any activation authorization; do not bypass the denied execution.


## Installed Phase A and private BFF service candidate - 4 December 2026

[S03 Phase A actual owner execution and readback](https://github.com/MichaelTrueX/SHSLearningStudio/pull/389#issuecomment-7403524765)
supersedes the transport plans above. S03 HEAD
7183de7b8202ff8d0d37c7a27e516aa1e511aa31 and corrected operator SHA256
b95580210a09e10603559ea54366a263b10daf2b76d91cb19f3a49fef11fee09.
The owner completed the reviewed resume operation after the original
Docker default false/null representation mismatch, without replaying
the SQL attempt. S03 verified exact schema, restricted role, one HMAC
row, no users/bindings/sessions, original volume and socket custody.
No repeat approval or operation for 108/116/117 or Phase A.

M01 actual metadata-only verification on truexdevelopment, processes
2078355 and 2078415: service account sumlaude-school-admin-dev UID/GID
60017, only its own group, nologin, /nonexistent home; root-owned mode0700
/etc and /var/lib dedicated directories; /run socket directory mode02710
UID70/GID60017. The unprivileged operator cannot stat the protected socket
entry; that permission denial is expected, not evidence of a missing socket.
No credential or root-only receipt values were read. The original exact
container is stopped, replacement 067d6e174ee92d21c90bc9f42057002c8505cddd278d7a9a552ba6ea2eba051d
running, both restart=no, network none and zero published ports.
Host PostgreSQL loopback5432 remains present. BFF service not found/inactive,
protected /opt runtime absent and Keycloak project stopped.

The inactive source template
services/identity/sumlaude-school-admin-dev.service.review connects that
actual Phase A service identity to the existing tested BFF application
commit eacd4d33f7c0a2387aaa840a88b3c513d88e5c74. The application bytes
are unchanged. The unit must NOT execute from the operator's private
staging directory or with the operator's Docker/sudo group privileges.
Its future reviewed root-owned immutable release path is
/opt/sumlaude-school-admin-dev/releases/eacd4d33f7c0a2387aaa840a88b3c513d88e5c74;
the existing user-owned runtime is only an inactive candidate. At deployment,
verify a root-controlled exact source/runtime manifest, rebuild the pinned
venv at the final path, and never execute a mutable user-owned environment
as root. Neither root installation nor session DB provisioning is part
of this source increment.

Systemd must consume S03's existing root-only db.env directly, retaining its
exact SUMLAUDE_SCHOOL_ADMIN_DSN and SUMLAUDE_SCHOOL_ADMIN_KEY_HEX entries.
Do not copy or disclose that file. Future separately reviewed root-only
identity.env supplies only DJANGO_SECRET_KEY, TOKEN_FERNET_KEY,
IDENTITY_PG_DATABASE, IDENTITY_PG_USER, IDENTITY_PG_PASSWORD,
IDENTITY_PG_HOST, IDENTITY_PG_PORT for the exact dedicated session store;
oidc.env supplies only OIDC_CLIENT_SECRET for the dedicated verified DEV
client. Fixed module/host/origin/issuer and route scope remain in source.
Environment files are mandatory, with exact key allowlists at eventual
installation. The unit checks the effective settings module, requires
Phase A verification markers, no recovery marker, socket and separate
owner-approved-go marker; these file checks alone are not authorization
or verification of receipt contents. The final reviewed local operator
must check actual Phase A/Phase B/provider evidence, all credential custody
and TLS/proxy configuration before creating any activation marker.

The existing loopback Gunicorn, Django checks, read-only service sandbox
and disabled access logging pattern are reused. No sudo, Docker access,
public listener, automatic service restart or boot activation. Restart=no
is deliberate because the current DEV socket is ephemeral and the S03
replacement also requires explicit controlled restart. No new provider,
framework, product database, dependency or public ingress is introduced.

Developer validation: five focused private DEV tests (one new unit
contract test plus the existing four) PASS, process1990668 exit0.
Systemd255 syntax validation process2083191 exit0 used the exact unit
with only the future executable and working directory paths replaced
by the existing staged runtime paths. No manager load/start was attempted.
This is source-level syntax, not installed runtime or independent release
acceptance. Unit SHA256
d94a78cfd8642bbf490dca7ef23cd204574d4ceabf5bc57532de25cab21ce48d.
The new template has not received independent final deployment review.
Existing 134/17 application test evidence is retained without a full
rerun for this config-only delta.

The earlier provider candidate's five fixes have a separate bounded
Codex static SOURCE REVIEW PASS (PR320 comment7402706865), but actual
provider qualification did not run after execution denial. Preserve the
hard-disabled provider apply and never bypass that denial. No legitimate
actual-provider QA evidence or assigned authorized execution operator is
available to this chat. Required next: actual source-bound provider QA
evidence; then complete the private verified synthetic identities and
S03 Phase B, reviewed session-store and TLS/runtime activation, and the
joined browser acceptance. No new service, credentials, binding, user,
route or PROD change performed by M01.


## Actual Django session-store migration qualification - 4 December 2026

This increment is separate from the denied actual-provider test. No
provider execution, identity assertion, password retrieval, live
activation or workaround is attempted. The Product Owner appointed
this M01 conversation as the responsible Keycloak test operator; see
Issue238. Ownership is resolved, but the execution restriction remains.

The earlier reduced PostgreSQL administrator integration harness created
its session table manually. Qualify the actual pinned Django6.1 migration
footprint before the separate session database is installed on the existing
host PostgreSQL. Reuse the existing reviewed production session-only
permission pattern (ops/bff_session_db_prepare.py) and the same existing
disposable socket-only QA harness. Do not run the production operator
against DEV or introduce a new identity stack.

Read-only actual host metadata process2131580, truexdevelopment: existing
PostgreSQL16.15 cluster 16/main online on loopback5432, BFF inactive/not
installed, S03 nonprivileged UID/GID60017 and protected config/socket
directory ownership retained. No root-only credential file, database
catalog, role password, or HBA value read. Host role/database collision,
actual TCP/SCRAM and cross-database access remain unverified.

The existing tests/run_school_admin_pg16.py now supports
--session-store-only, which loads no S03 fixture or actual provider.
It creates a fresh test database and role with the exact intended name
m01_school_admin_dev_identity inside the existing isolated disposable
cluster. Migrate as the fixture owner using actual common Django6.1 apps
with feature flags OFF and an example.invalid issuer. Require exactly
three owner-controlled public tables and three expected Django migration
records. Grant the separate nonowner, no-membership, NOINHERIT runtime
role only CONNECT, schema USAGE and SELECT/INSERT/UPDATE/DELETE on
django_session. Test actual denial of other Django table reads, schema
CREATE, TEMP and TRUNCATE. A fresh Django runtime subprocess with synthetic
values exercises existing Fernet token envelopes, save, reload across a
closed connection, rotation with old key invalidation, update and flush,
then checks the table is empty.

Reproduction on the authorized unprivileged omnilyzerdev worktree:
    .qa/venv/bin/python -B services/identity/tests/run_school_admin_pg16.py \
        --postgres-bin "$PWD/.qa/pg-root/usr/lib/postgresql/16/bin" --session-store-only

Actual developer process2098276 exit0, PG16.15, Django6.1, psycopg3.3.4:
M01_ACTUAL_DJANGO_SESSION_MIGRATIONS_PASS tables=3 migrations=3;
M01_REAL_SESSION_RUNTIME_DML_ONLY_PASS;
M01_REAL_DJANGO_SESSION_ENCRYPTION_PERSIST_ROTATE_DELETE_PASS;
M01_HOST_TCP_SCRAM_AND_CROSS_DATABASE_HBA_NOT_QUALIFIED;
DISPOSABLE_CLUSTER_STOPPED. Clean private scratch disposal after success.

The fixture's private owner-only Unix socket uses trust authentication;
it does not qualify actual host SCRAM or HBA. Importantly, revoking
PUBLIC privileges on the new database alone does not establish denial
of connections to OTHER databases that retain PUBLIC CONNECT. Before
real installation, verify the exact existing local PostgreSQL HBA and
require a narrowly scoped database-and-role-specific SCRAM allow rule
and rejection of this login on other databases/transports, without
changing unrelated database access or weakening authentication. Verify
the actual role/DB is absent and all existing services are preserved,
prepare the protected separate identity.env and owner-controlled schema,
and prove positive/negative connection and grants in the approved local
operation. This test is not a live installation operator or approval.
No persistent database/service/credential/identity mutation. No changes
to production settings, the existing 17-test S03 gateway suite, the
provider candidate or its hard-disabled apply. The new fixture is
developer evidence and has not received independent review.

S03 Phase B qualification now also verifies the actual current adoption
pin after upgrade/replay and denial of newly signed gateway requests
after session revocation, with no new writes. See PR389 comment7407640655,
tested fixture commit 645bf9aa2efd3f09ab7689c115678950197ff41f and later
doc-only HEAD ac618c17fceb2c3aae1f4e2aeb07ae4acdd8411e. Independent
S03 changed-risk QA is still pending. No live Phase B, verified OIDC
subjects, provider qualification or browser acceptance is implied.


## Session-store SCRAM and database isolation qualification - 4 December 2026

The previous socket-only/trust limitation is superseded for the disposable
session-store fixture only. The existing --session-store-only mode uses
a private owner-only Unix socket for DBA setup and a new ephemeral IPv4
loopback TCP port for the restricted runtime login. The existing gateway
fixture retains socket-only transport. No actual host configuration changed.

The test uses the exact intended role/database, a role-specific HBA prefix
allowing SCRAM only on the intended database via IPv4 loopback, explicit
rejection on other databases and socket/other transports, and a separate
generic loopback SCRAM fallback for an unrelated synthetic control login.
The unrelated postgres database deliberately retains PUBLIC CONNECT.
Two fresh synthetic credentials remain private. The test requires explicit
wrong-password, cross-database and socket rejection, not merely timeout.
Positive TCP login is bound to the actual fixture database, loopback port
and postmaster start time. Actual Django migrations, limited session DML,
Fernet envelope persistence, rotation and flush run over real SCRAM.

Actual developer process2102521 exit0:
M01_DISPOSABLE_SCRAM_WRONG_PASSWORD_CROSS_DB_SOCKET_DENIAL_PASS;
M01_ACTUAL_DJANGO_SESSION_MIGRATIONS_PASS tables=3 migrations=3;
M01_REAL_SESSION_RUNTIME_DML_ONLY_PASS;
M01_REAL_DJANGO_SESSION_ENCRYPTION_PERSIST_ROTATE_DELETE_PASS;
M01_DISPOSABLE_SESSION_STORE_SECRET_LOG_CHECK_PASS;
M01_ACTUAL_HOST_HBA_AND_INSTALLATION_NOT_QUALIFIED;
DISPOSABLE_CLUSTER_STOPPED.
No generated fixture password was found in the checked server log.
IPv6 and replication rejection rules were syntax-checked, not exercised
with actual IPv6/replication connections.

Targeted default regression process2103560 confirms original gateway
fixture remains socket-only, read-only HBA metadata query syntax is
accepted on the disposable PG16.15 instance, and clean shutdown.
No repeated full gateway suite; no independent review of the new delta.

Actual host metadata process2133084: truexdevelopment PG16/main online;
existing HBA file protected mode0640, PostgreSQL owned; ordinary host
account could not read it or establish its own-role catalog connection.
No secret or actual HBA content was read. Do not try other identities
or bypass the privilege boundary. A proposed documentation edit with
a local DBA command example was rejected by the remote command control;
the executable example is omitted, not rerouted.

The later local DBA readback and source-only installation proposal are
recorded below. The disposable qualification did not apply any host change.
Keycloak qualification remains blocked and live provider apply remains
hard-disabled. M01 is the appointed responsible operator.

## DBA-reviewed DEV HBA preimage and proposed installation - 6 December 2026

The local DBA readback identified `truexdevelopment` PostgreSQL 16.15 on
`localhost:5432`, data directory `/var/lib/postgresql/16/main`, and the
protected `/etc/postgresql/16/main/pg_hba.conf`. It reported 12 rules from
one file with no parse errors, no database or role named
`m01_school_admin_dev_identity`, and `scram-sha-256` password encryption.
The SHA-256 in `services/identity/ops/school_admin_dev_session_hba.py`
pins that exact HBA file. The last two rules reported use `trust`, so the
role-specific rules must take precedence before the new role can log in.

The proposed HBA is the exact seven-line block shared with the disposable
session-store test, followed by every original byte. Access for this role
requires SCRAM on IPv4 loopback and the exact session database. Unix socket,
other database, other IPv4, all IPv6 and physical replication attempts match
explicit reject rules. The helper prints only the original and proposed
hashes when given the reviewed preimage on standard input. It refuses a
changed preimage. Its reverse returns the exact original bytes only when
the current file matches the complete proposed HBA.

This is the installation order to review for the local DBA:

1. Confirm the target cluster, HBA path, file ownership/mode, pinned hash,
   absent role/database and current logging and authentication settings.
   Keep the DBA connection open, serialize HBA edits, and save a protected
   backup of the exact reviewed file and its metadata. Atomically install the
   proposed file with the original ownership and permissions. Check the
   seven first rules and the full parse, then reload. Check the reload
   results and open a fresh existing DBA connection. Keep the original
   connection for recovery. The on-disk rule view and the reload request
   alone do not prove the rules are active.
2. Provision a dedicated database and a restricted `NOLOGIN` app role
   with a SCRAM verifier. Revoke default public database access and keep
   ownership and migration authority with the DBA. Apply the already
   qualified Django migrations with DBA access. Give the runtime role
   CONNECT on this database, USAGE on the session schema, and SELECT,
   INSERT, UPDATE and DELETE on `django_session`. Keep credentials in
   the existing protected runtime environment.
3. While the role is still `NOLOGIN`, test the loaded rules. From IPv4
   loopback to the session database, send a deliberately incorrect
   password and require the specific password-authentication failure
   with the server detail identifying the new SCRAM line. Probe the
   existing postgres database and a Unix socket as the same role and
   require explicit HBA rejection for each. A generic role failure
   or ambiguous result keeps the role at `NOLOGIN`. Enable LOGIN
   only when these probes and the ownership and grant checks pass.
4. Verify a fresh SCRAM connection on IPv4 loopback with the runtime
   role's real credential and repeat the different-database and socket
   denials. Confirm session persistence and the absence of schema or
   migration privileges. Keep the BFF off the database until these checks
   pass.

On failure after role creation, leave the restrictive rules in place,
disable LOGIN, and close only sessions for the dedicated role. Restore the
protected backup only after confirming the role cannot authenticate, it has
no active sessions, and the current HBA still matches the proposed file.
Reload and verify fresh existing access. If the HBA drifted, retain the
backup and inspect the changes before touching it. Preserve database
contents if created and record the exact phase and file hashes.

The local DBA completed this procedure. See the recorded installation
receipt below for the applied HBA hash and verification results.

### Approved DBA installer

The local DBA entry point is
`services/identity/ops/school_admin_dev_session_install.py`, SHA-256
`279d099e8e55b26d666fd5aaf4e609b16439a913f33e07b9fd41862df5338b5d`.
It requires the reviewed HBA helper and the existing staged offline wheels
at their exact hashes. Run the reviewed installer bytes using the local
privileged bootstrap's in-memory SHA-256 check. Keep the existing SSH/DBA
recovery access open. The operator checks the exact host and cluster again,
locks the dedicated config scope, and takes a root-only backup before
changing the HBA. If the HBA phase fails before role creation, it can
restore the byte-exact original, signal a reload through the local DBA,
and verify fresh DBA access. This recovery receipt covers disk contents
and a fresh connection. It does not independently prove the timing of
the restored rules' reload.

The initial database admits no connections until PUBLIC access is revoked.
The application role stays NOLOGIN through Django migration and the
matched-rule and rejection proofs. The credential fragment is created
with mode 0600 in the existing protected config directory under
`identity-session-db.env.pending`, which the BFF unit does not consume.
On a caught failure after LOGIN may have been enabled, the operator
disables LOGIN and drains only sessions for this role. After a later-phase
failure it preserves the restrictive HBA, the database, and the protected
recovery state for DBA review. Do not repeat apply on partial state.

A disposable unprivileged PostgreSQL 16.15 fixture completed the apply
path and an injected pre-role HBA failure. It verified exact HBA rollback,
fresh DBA access, the actual Django 6.1 migrations, matched SCRAM while
NOLOGIN, explicit cross-database and socket denials, session DML through
the restricted role, and the protected fragment's mode. The fixture used
temporary paths and an ephemeral port. Independent source review passed
for the installer hash above. The owner approved this specific DEV
installation. Persistent host apply requires the local DBA because the
remote terminal blocks sudo. No production, provider or BFF activation is
part of this operation.

### DEV installation verified by local DBA - 6 December 2026

The owner ran the checksum-bound installer from PR #320 commit
`70343d9da6aab51901d8e302278f67ebec174b05` on `truexdevelopment`.
The final receipt was:

```text
original_sha256=8ee6384e374a4785a2c75f8fa28506bb24e2f9d98e5238ebf70a756e42f163b0
installed_sha256=d624027a2a73b7c6e2a7eeed68d5a2b8122473cbfc126ab01c83f923a010d91a
M01_DEV_SESSION_DB_INSTALL_PASS
```

This closes the session database installation prerequisite. The installer
proved the loaded SCRAM rule, explicit cross-database and Unix-socket
denials, restricted session table access, and successful session DML
with no remaining verification rows. The protected credentials are staged
in `identity-session-db.env.pending`. The follow-up host readback showed
PostgreSQL 16/main online on port 5432 and
`sumlaude-school-admin-dev.service` not installed/inactive. The installer
is consumed and must not be reapplied. The separate Keycloak and private
BFF acceptance steps remain pending.

### Private BFF package staged and smoke-tested - 6 December 2026

The inactive package is staged with mode 0400 on `truexdevelopment` at
`/home/trusthansen/.local/share/m01-bff-inactive-830f0d5-9vugzc8x/school-admin-dev-bff.tar.gz`.
Archive SHA-256 `fe299f9c6a4b0b120e4deb0d5b50b0ecd3ae8ea151e7ef05ac53a6ed23cf14f9`.
Embedded manifest SHA-256
`e7a7909579b5489adb218d1059b25526889a2699403bddc30e677cbacd036c8a`.

The package contains the application from
`830f0d5abbf253b604fe404d086ba9ef2fad3c45`, the inactive unit from
`aeeaca11ff809950badd49756205b8f2f6037dd0`, the existing 13 pinned
wheels, and their checksums. The runtime source bytes also match PR #320
at the packaging commit. It contains no credentials or copied virtualenv.
Any future install must verify these exact bytes, build the environment
offline at its final path, and retain the current activation requirements.

From freshly extracted package bytes, the offline dependency check and
Django deployment check passed. Django reported the existing W005 and
W021 HSTS warnings for subdomain inclusion and preload. The tested
systemd unit used temporary executable paths and passed syntax validation.
Gunicorn started on a temporary private Unix socket. Actual HTTP
requests returned an unauthenticated session, denied the administrator
POST without CSRF, returned 404 for a learner route, and rejected the
public product host. All requests used synthetic configuration.
Process 2636979 exited 0 and the temporary process and files were
removed. Host readback afterward showed the BFF unit absent/inactive.

This confirms runnable package inputs independently of the installed
session database. The real HTTPS route, signed Keycloak login, and
S03 Phase B bindings remain outside this smoke test. The next integration
dependency is the approved live qualification of the private provider and
the verified synthetic subject handover required by
[S03 PR #389](https://github.com/MichaelTrueX/SHSLearningStudio/pull/389#issuecomment-7408066989).
The provider execution restriction and activation marker requirements
remain in force.

### Reduced local qualification plan | 6 December 2026

The existing private provider has no containers, no listener on port
18080, and no Serve or Funnel route. The existing local PostgreSQL volume
is present, both cached image IDs match the repository pins, and the base
Compose SHA-256 still matches the completed cold checkpoint plan. The
owner returned checkpoint plan
`6c25b0508b816d28b42a5b817490a218ee3f2c45bf3c3114710215de9f20294b`
and verified archive SHA-256
`3fe98681bf322dad2a12fba7000ff4b0849bb4206105b9efa06fb38137ef3827`.

The credential-free import file is now staged beside the existing Compose
file as `omnilyzer-school-admin-dev-realm.json`, mode 0400, SHA-256
`7340053f98cf7b228372ae4ccd9573aa988adfc71315144b54fde1ee3ea7f1f7`.
The renderer output was checked for the one disabled confidential client,
PKCE S256, the exact private callback, three disabled synthetic users,
and the absence of credentials. The original Compose and volume remain
unchanged.

1. After authorization for the exact local startup, use the original
   Compose and the baseline overlay only. The two rendered models keep
   the exact existing database volume, cached images and network. In
   baseline mode Keycloak starts without import or bootstrap admin
   settings. Both services use restart=no during qualification. Keycloak
   binds only 127.0.0.1:18080 and PostgreSQL has no exposed host port.
   Keep Serve and Funnel empty. With the read-only issuer check's
   `baseline` command, save the original issuer and public key digest
   in trusted local custody. Stop on a preexisting pilot realm.
2. Stop the baseline cleanly and use the same files plus the import
   overlay. The only import mount is the staged, read-only pilot file.
   Use the checker's `verify --baseline <receipt>` mode to require
   both exact OIDC issuer documents and the unchanged original JWKS
   fingerprint. The checker uses the intended proxy headers over
   loopback. It does not establish TLS or validate signed user login.
3. Keep the pilot client and synthetic users disabled and leave S03
   authorization untouched. Confirm the private HTTPS route separately
   before signed pilot logins and the protected S03 subject handover.

Docker Compose 5.5.0 rendered both models from the actual base with
credential resolution disabled. The model comparison checked exact
allowed differences and the same PostgreSQL volume, private network
and loopback bind. Synthetic verifier checks rejected an existing
pilot, changed original signing keys, wrong revocation endpoint and
malformed S256 metadata. Bounded independent source review passed.
No actual provider process or network exposure was started. This path
does not invoke the held Admin API operator.

### Local pilot realm qualified | 6 December 2026

The owner approved the two-phase local operation at exact PR #320 commit
`f90c8648d0f58a85115fdf934b19f6c267030d49`. The current volume identity
matched the verified cold checkpoint. The baseline served
`omnilyzer-dev` with its expected OIDC endpoints and public signing keys,
and the pilot realm returned 404. Both baseline containers stopped
cleanly before startup with the dedicated import mount.

The second startup served both exact issuers from the existing
PostgreSQL volume on `truexdevelopment`. The read-only check returned
`original_keys_preserved=true` and
`M01_PILOT_REALM_LOOPBACK_QUALIFICATION_PASS` (process 2709150, exit 0).
The original JWKS SHA-256 before and after was
`6ee9204d8c39534a0fa09f199ca2e6115056eeeffdad51a8e31ce33434cceffa`.
Pilot JWKS SHA-256 was
`0da303edc833e34cef3e33f902f27c538b130a4185d35e2356bfff4b3cc429ca`.
Host receipts are under
`/home/trusthansen/.local/share/m01-keycloak-local-qualification-f90c864`.
The approved import used the disabled client and synthetic user input.
The operation made no client or user activation calls.

The host still has the two approved images, original database volume,
restart=no, Keycloak bound to 127.0.0.1:18080, no published PostgreSQL
port, and no Tailscale Serve or Funnel route. This closes local issuer
qualification for the declarative startup path. The attempt is complete
and must not be repeated. The private HTTPS route, actual signed pilot
logins, S03 Phase B binding and private BFF activation remain open.

### Private HTTPS virtual host prepared | 6 December 2026

The node already serves DEV websites through Nginx on port 443. Use its
existing listener and a separate exact SNI virtual host with the node's
Tailscale certificate. The existing Tailscale daemon has no configured
operator for this account. No Serve/Funnel route or broad delegated
privilege is required. The new virtual host is loaded after the current
sites to preserve the existing selection order.

The candidate admits HTTP requests only on the exact Tailscale IPv4 or
IPv6 destination, from the node or the four pinned DEV peers
`omnilyzerdev`, `small-laptop`, `michael-ThinkPad-T480` and
`sumlaude-laptop`, and only with the exact hostname/SNI and TLS 1.2/1.3.
It forwards only the pilot OIDC endpoints, browser login actions and
static assets. It reconstructs proxy headers, admits a narrow set of
original request headers, and disables access logging. The shared
listener can present the pilot TLS certificate before the HTTP
destination and source checks execute.

Reviewed configuration SHA-256
`fff82d100c2d0e6656c654dbf3d996e2e3c256314fd3b666ce6ff4bc06fee0f7`.
Reviewed local installer SHA-256
`8621b1b88a3b56dc3c4467d2e6073b04ff5aa86f621222d41520c58e5a9d4964`.
The installer verifies the actual host, node and peer addresses,
automatic Tailscale netfilter mode and kernel routes through
`tailscale0`. It pin-checks the staged configuration, obtains the
certificate in a root-only directory and verifies the Nginx config
before a reload. Local post-checks require real certificate validation,
exact issuer and key fingerprint over both Tailscale address families,
explicit HTTP denials, and preserved TLS identities for two existing
DEV vhosts. It reverts its own site on failure and checks recovery of the
earlier TLS state. A failed recovery preserves a protected HOLD marker.

A temporary unprivileged Nginx TLS test verified actual pilot discovery
and JWKS, separate source and destination denials, excluded realm/admin
paths, and existing virtual host selection with a test certificate.
A simulated upstream verified POST body and header preservation. The
installer's publication, rollback and recovery-HOLD branches passed
scoped fixtures. Bounded independent source review passed. The current
host's existing TLS identities and exact routes to all eligible
Tailscale peers were also read back. A separate peer resolved the exact
node DNS name. Live HTTPS installation requires the local root operator.
After it succeeds, verify the certificate, issuer and explicit path
denials from an authorized separate Tailscale peer. No Keycloak client,
test user or S03 authorization change is part of this operation.

### Private HTTPS verified from a separate Tailnet node | 6 December 2026

The owner ran the exact local installer staged from
`db4fafa5e7e3ca8d1770dcde136432b390effa28` and returned
`M01_DEV_TAILNET_HTTPS_PASS` and
`M01_EXISTING_NGINX_TLS_VHOSTS_PRESERVED`. The host readback also showed
Nginx active and empty Serve and Funnel configurations.

A separate authorized peer, `omnilyzerdev`, verified the TLS
certificate with its system CA store, the exact pilot OIDC issuer and
the same JWKS SHA-256 as the loopback receipt. Both IPv4 and IPv6 peer
requests returned HTTP 404 for the administration path, master realm,
original realm and health path. IPv4 used normal MagicDNS resolution.
The peer's IPv6-only lookup did not resolve the hostname, so the IPv6
probe selected the pinned Tailnet IPv6 address while retaining the
issuer hostname for SNI and certificate verification. External proof
processes 3518340 (IPv4) and 3518524 (IPv6).

This closes the private HTTPS route milestone. The pilot client and
test-user activation, signed login, S03 Phase B and BFF acceptance
remain pending.

### Signed pilot login verifier and actual disabled-client evidence | 6 December 2026

The exact BFF OIDC source at application commit
`830f0d5abbf253b604fe404d086ba9ef2fad3c45` validated the real pilot's
HTTPS discovery and its pinned public signing keys on
`truexdevelopment`. A normal credential-free Authorization Code
request with PKCE S256 returned HTTP 400, “Client disabled”, without a
redirect. This establishes the current blocker before credential
submission (process 2749158, exit 0).

[The dedicated signed login verifier](../../services/identity/ops/school_admin_dev_signed_login.py)
has SHA-256
`314b30391a90fc7f6f5e086015a668887e9bae2974a36f7855c6a0e1228a1810`.
It uses the staged BFF environment under the local nonroot operator with
Python `-I -B` and a clean environment. Its input is a mode-0600 JSON
file in operator mode-0700 custody. Input contains only the pilot's
confidential client secret and the three synthetic accounts' existing
provider UUIDs and unique test passwords. The usernames and endpoints
are fixed in source. The verifier performs each normal browser-form
exchange with a separate cookie jar and the exact existing callback.
It checks callback state, uses the existing product verifier for the
signed issuer, audience, subject, expiry and nonce, pins all refreshed
and cached signing keys, and asks Keycloak to revoke each test refresh
token. It writes all three full subjects only to a new local mode-0600
receipt and returns its digest. The receipt contains no credentials and
does not establish adult declaration, school membership or S03 scope.

Synthetic fixtures verified the login action and callback checks,
wrong-subject rejection, cleanup, and protected receipt. Real public
OIDC verification also proved rejection of a synthetic change in a
forced JWKS refresh. Bounded independent source review passed. Before the activation recorded below, the provider rejected the
disabled client before any credential submission.

The next approval is specifically for the existing
`sumlaude-school-admin-dev` client and the three imported
`author`, `reviewer` and `unbound` synthetic users in
`omnilyzer-school-admin-dev`. The local Keycloak administrator must
reconcile the exact disabled objects and their absence of management or
application roles, give them fresh DEV-only credentials in protected
custody, activate only these four objects, and run the verifier against
their actual provider IDs. The master/admin surface remains local and
the legacy realm and S03 authorization stay outside this operation.
On unsuccessful verification, disable the four objects before treating
the operation as complete. The earlier held Admin API apply is not part
of this procedure.

### Actual signed synthetic pilot login | 6 December 2026

The owner approved activation of the existing pilot client and the three
imported synthetic identities. The exact
[activation operator](../../services/identity/ops/school_admin_dev_enable_synthetics.py)
was independently source-reviewed at SHA-256
`9fd021793668b3506543c77f52e4731ec7e2289edb553c1598b98997bf911901`.
It verified the current loopback runtime and pilot signing keys before
local DEV management authentication. It confirmed the exact four
objects were disabled, the three users were unique and held no
application or management authority, admin-event details were disabled,
and the confidential PKCE client used only the existing callback. The
operation enabled only those four objects in the dedicated pilot.

Actual authorized process 2758418 completed with exit 0 and
`M01_SIGNED_DEV_PILOT_PASS identities=3`. Each synthetic account
completed its own authentic Authorization Code + PKCE exchange over the
established private HTTPS route. The unchanged product verifier
validated the actual RS256 signature, issuer, client audience, expiry
and nonce. Each subject matched the exact imported account and refresh
revocation succeeded for all three.

The protected signed-subject receipt was read back at
`/home/trusthansen/.local/share/m01-pilot-signed-6e063ed/signed-subjects.json`,
SHA-256
`6c771f583894fba3984be155fb827c508f1f1d7a5f344f6118d2f0113665b081`.
The owner-only 0600 receipt contains exactly three distinct opaque
subject IDs for author, reviewer and unbound. Credentials remain in
a separate mode-0600 file in the same mode-0700 directory. Neither was
published. The activation attempt is complete and must not be replayed.

This supplies genuine signed principals for S03 Phase B. The receipt
does not assert adult declaration or school authorization. S03 must
still bind controlled declaration and scoped admission evidence to
author/reviewer and preserve the negative account without a binding.
The actual BFF/S03 browser acceptance remains a later operation.

### S03 Phase B handover preflight | 6 December 2026

S03 PR #389 HEAD
`a1a7258a736976336638ab3af033058c93127e2d` supplied the exact
Phase A guard `b95580210a09e10603559ea54366a263b10daf2b76d91cb19f3a49fef11fee09`.
On `truexdevelopment`, the existing isolated
`sumlaude-s03-dev-admin-pg16` container matched the approved image,
volume, isolated network and unpublished ports. The existing
`state_sql("provisioned")` ran in a read-only transaction on the actual
PostgreSQL 16.15 target. It returned
`S03_PHASE_A_EMPTY_DATA_AND_RESTRICTED_ROLE_PASS` (process 2772946,
exit 0), including the empty 60-table baseline apart from the one
Phase A key, and the restricted login/capability ACLs. Phase A and the
DB migrations were not replayed.

The protected proposal is
`/home/trusthansen/.local/share/m01-pilot-signed-6e063ed/s03-phase-b-scope.json`
with SHA-256
`7e96c9537b0471a0b191461010b943ac96f150051e61ddfe3b4bb1623bff28dd`.
It pins the actual three-subject signed receipt, installed S03 target,
and fixed QA school/programme IDs from the existing S03 fixture. The
proposal gives the two synthetic author/reviewer profiles a single
test-school scope for up to 24 hours from admission. The third signed
subject remains unbound. This proposed increment is scoped to testing
school access and the negative account. There is no learner enrollment,
curriculum publication, DB migration or native runtime change.

The scope file contains hashes, public scope values and the protected
receipt reference. Full opaque subjects stay in the existing 0600
receipt. The present OP decision is whether to proceed with the
synthetic adult declaration and the two time-limited grants in the
exact proposed scope. Record the actual scoped declaration/decision
evidence and review the bound Phase B transaction before writing to
the dedicated database. No declaration, admission or Phase B write
was performed during this read-only preflight.

### Phase B admission transaction qualified in a disposable database

The [scoped transaction renderer](../../services/identity/ops/school_admin_dev_s03_phase_b_sql.py)
was tested at SHA-256
`6fabf1ec9b67dc6c96e5e1fec42de37894733b68cd0360b0b44a5df371d023f8`.
It uses the reviewed S03 Phase A guard before and after acquiring the
existing table locks, inserts only the proposed synthetic school,
programme, two people and their two memberships/identity links, and
checks the complete table inventory before commit. It accepts only
distinct provider UUIDs and separate time-bounded declaration evidence.
Links expire at most 24 hours after admission. It renders SQL and does
not connect to the live database or supply authorization.

The test restored the exact S03 post117 schema-only archive
`1b59e4ee94cff226fd055bff6ac784a7f41ccd0179ed56260958ebe9db924a1d`
in a disposable PostgreSQL 16.15 Unix-socket-only cluster, with a
synthetic environment marker, synthetic subjects, and the existing
transport's synthetic SCRAM setup. SQL116 accepted both scoped users
via the restricted SCRAM login and denied the unbound identity and
a request for a different programme. A wrong environment identity,
future declaration, injected late failure, and replay were denied.
The late failure left the exact prior Phase A state. No verification
sessions remained. The disposable database was stopped and removed.

The script sets psql ON_ERROR_STOP before starting. A wrong target also
failed with default caller error handling and emitted no commit marker.
Process 2780121 exited 0 with
`M01_PHASE_B_POST117_EXACT_SCHEMA_TWO_AUTHORIZED_UNBOUND_DENIED_PASS`,
`M01_PHASE_B_RESTRICTED_ROLE_WRONG_PROGRAMME_DENIED` and
`M01_PHASE_B_WRONG_TARGET_FUTURE_DECLARATION_LATE_ROLLBACK_REPLAY_PASS`.
The actual isolated S03 instance was not a test target. The pending
local operation still requires the owner decision for the protected
scope digest `7e96c9537b0471a0b191461010b943ac96f150051e61ddfe3b4bb1623bff28dd`,
real synthetic declaration evidence bound to the signed principals,
and an exact reviewed local execution path.

### Attended local Phase B operator prepared

The [local root operator](../../services/identity/ops/school_admin_dev_s03_phase_b_local.py)
is reviewed at SHA-256
`16144662555365c20b9de86be4c4dca0872f5dad6d2c5204d2bc5eebda25585e`.
It loads the installed, root-owned Phase A resume source and the exact
Phase B renderer from hash-verified buffers. It also binds the existing
protected scope and signed receipt. It uses the original Phase A lock
and rechecks the installed replacement, socket, normalized schema and
unbound Phase A baseline in a read-only transaction.

The local owner runs the checksum-bound root preflight first. The apply
mode repeats the preflight and asks on the controlling terminal for the
actual synthetic 18+ declaration for both signed test profiles and at
most 24 hours of access to the one QA school/programme. The owner must
confirm the exclusive S03 write window before typing the exact phrase.
A refusal or timeout creates no receipt and submits no SQL. An accepted
answer is recorded once, with separate subject-bound declaration
digests, before submitting the previously qualified transaction. A
separate protected readback verifies both exact links and the unbound
negative. The durable attempt marker prevents replay on uncertain
outcomes. Each granted link expires automatically, and an unclear
outcome requires read-only reconciliation through the existing DBA path.

The exact owner operator ran on the restored disposable PostgreSQL
16.15 schema (process 2790026, exit 0) with the live-target/root directory
checks replaced by fixture boundaries. The real SQL execution proved
refusal before writes, successful admission and readback for the two
synthetic fixture subjects, and replay refusal. A separate controlling
pseudoterminal exercise (process 2790302, exit 0) verified both the
decline and exact-phrase paths. Bounded independent source review passed.
Only a local root execution and the owner's actual terminal statement
can supply real Phase B authorization. No Phase B write to the active
DEV database has been performed by this preparation.

### Owner terminal confirmation uses one word

The owner terminal passed both preflights twice and entered `GODKEND`.
The earlier exact-phrase matcher stopped before creating any operation
receipt or submitting SQL. Use only the updated operator at SHA-256
`c6b5a6b73d897e856ecf075f03b35a50e0c67f8598a2b25b274889f43185c0d8`.
The prompt and exact comparison now use `GODKEND`. No input from the
earlier declined attempts is carried forward. The declared scope,
read-only preflight, protected custody, duration and transaction bytes
are unchanged. Controlling-terminal test process 2799454 passed the
exact one-word approval, explicit decline and blank-answer cases.

### Actual Phase B admissions verified | 6 December 2026

The local owner used the checked launcher and entered the exact one-word
approval in the controlling SSH terminal. The read-only preflight passed
and the actual operator returned
`M01_PHASE_B_ADMISSIONS_VERIFIED bound=2 unbound=1`. The protected local
completion receipt SHA-256 is
`0b80c56e7ec12283c535eea662e6662bad29d99d7de9248d0666458b582d3bb0`.
The operation is consumed and must not be rerun.

A separate read-only PostgreSQL snapshot on the pinned isolated S03
instance returned `M01_PHASE_B_INDEPENDENT_READONLY_PASS`
(process 2826784, exit 0). It observed the exact DEV environment,
two distinct active bindings at the expected link/actor IDs, two scoped
school memberships, one matching programme, and zero admin sessions.
Both grants respect the 24-hour cap and expire on 7 December 2026 at
21:02 Asia/Manila (minute precision). The negative subject remains
unbound as verified by the attended operator. The follow-up probe
returned only aggregate counts and the expiry, with no opaque
subjects or credentials.

The BFF service was absent at the Phase B checkpoint. The completed
database admission and signed Keycloak login supplied the prerequisites
for the private activation and Chromium acceptance recorded below.

### Private HTTPS BFF activation prepared | 7 December 2026

The operator `services/identity/ops/school_admin_dev_bff_install.py` has
SHA-256 `4392e7c75ddaab05d0134fb83fd9907ad42e3e70bf19636c4d7afc7472573218`.
It installs the pinned offline BFF package into the private DEV server
only. Root creates the Unix listener before starting Gunicorn. Nginx
routes to the protected socket via a dedicated localhost HTTPS test port.
Existing Nginx virtual hosts keep their configuration and the test CA
stays scoped to the browser test. The added service has no boot enablement.
The installer retains a root-owned attempt record and release tree on
failure. It attempts to detach the HTTPS route and stop both units before
removing their configuration and the new credentials.

An isolated test on truexdevelopment (process 3100415, exit 0) used the
pinned offline wheel set and real Gunicorn with an inherited descriptor.
The test verified TLS, the BFF route forwarding and callback query
preservation, a denied path, and loss of the upstream when Gunicorn
stopped. The installed Phase B grants were also rechecked read-only.
Bounded independent source review passed at the exact operator SHA-256.

Run `~/.local/share/run-private-bff` in the owner's SSH terminal on
truexdevelopment and enter `GODKEND` at the local prompt. The launcher
verifies the operator bytes before invoking them as root. The installer
requires at least 15 minutes of remaining Phase B access. A
`M01_PRIVATE_BFF_HTTPS_READY` receipt confirms the private HTTPS route
and an anonymous BFF response. Live browser verification must still
check authenticated access for both scoped profiles, denial for the
unbound profile, and logout. The private landing route is a QA page.
S01 product UI acceptance remains separate.

#### SSH approval launcher correction

The first attended BFF run passed preflight and returned HOLD at the
approval prompt after the owner entered `GODKEND`. The unit and HTTPS
listener were absent after the refusal. The replacement launcher
`services/identity/ops/run-private-bff.sh` leaves the terminal attached
as standard input for sudo and reads the installer through a separate
verified regular file descriptor. The original operator SHA-256, root
preflight and exact local approval remain in force.

Launcher SHA-256 `aecad8397b921612fe6379960d7fa473e6af84b5b05be230d59a82a0c9396a25`
passed bounded independent source review. An isolated pseudoterminal
fixture on truexdevelopment (process 3107820, exit 0) exercised the exact
operator prompt with successful input, refusal, a blank line, disconnected
stdin, an unsafe mode, a checksum mismatch and a symlink. It ran no
privileged activation. The same SSH command launches the replacement.

#### Recovery from the first stopped offline build

The launcher's corrected SSH prompt accepted the owner's approval. The
installer stopped at `runuser` before placing credentials or creating the
service, socket or route. The root `.venv` directory was mode 0700 under
the installer umask. The original permission loop had updated only the
contents. The build now makes the environment directory traversable
before checking the pinned dependencies as the service account.

The revised operator SHA-256 is
`901b4338924ee0d52aa15afd6e575aac4852ca1a8abeec825992b55abe0010f6`. It accepts the
previous root-owned build only for the known attempt, after matching the
complete extracted package to the pinned archive and checking for the
absence of activated paths. After attended confirmation it records the
one-time retry and keeps the old tree under
`/opt/sumlaude-school-admin-dev.failed-4392e7c` with mode 0700. It builds
from the pinned archive again. The existing rollback still applies.

The live read-only check matched all 32 package files and confirmed the
Phase B grants. The isolated exact-package test with umask 077 verified
the corrected directory permissions, dependency check, stopped-tree
preservation, refusal on drift and replay rejection (process 3113597).
The updated prompt passed acceptance/refusal and source-custody tests in
an isolated pseudoterminal (process 3114269). Independent bounded source
review passed at the exact operator SHA-256. The owner ran the same SSH
command for the successful activation recorded below.

### Live private DEV browser acceptance | 7 December 2026

The owner confirmed the one-time rebuild. The actual service-account
dependency check and private HTTPS readiness check passed. The
installed BFF and Unix socket were both active. Nginx listened on
`127.0.0.1:18444` for the test origin. Both units were static.

A live Chromium run on truexdevelopment (process 3117952, exit 0,
operator source at PR #320 commit
`778f9156d7b150a0b251c1df2bdd3130c61efa34`) returned
`M01_PRIVATE_BFF_BROWSER_PASS admitted=2 denied=1 logout=3`.
The browser test SHA-256 was
`00b3221524a89c1222e191f8254f62f67b972c47668314e2a5941daf6d3e1ba3`.
It used separate browser contexts and a temporary private-CA trust
store. Both admitted profiles signed in through the DEV Keycloak
realm, activated school administration for QA ONLY school A/program A,
and received HTTP 200 from the programme status endpoint. The same
two profiles received HTTP 403 for the alternate programme. The
unbound profile signed in successfully and received HTTP 403 on
school-admin activation. All three logouts revoked the provider
refresh token and returned the browser session to anonymous.

The independent database readback (process 3120879, read-only
transaction) verified two revoked school-admin sessions for the two
expected identities, zero active scoped sessions and zero unexpected
identities. The two admission grants remain scoped and expire at
21:02 Asia/Manila on 7 December 2026.

This is live private M01 BFF and API acceptance. S01 joined product UI
acceptance and any production deployment are outside this receipt.

### S01 joined browser integration checkpoint | 7 December 2026

The exact SHSLearningStudio S01 drafts #325
(`d70920d56fb8dfd9aa7fc803aae14500ae1d9639`) and #243
(`141f628bab5b5dc402293249de870a42b563c6e6`) expose learner entry
points. Neither supplies a school administration page. The #325
private entry only accepts the GTM-001 learner route or the approved
private topic route. Separately, the active M01 origin responds at
`/school-admin/` with the plain text QA landing page. The live S01
school-admin journey therefore has no frontend candidate to exercise.

S01 can integrate the first screen against the existing private
origin with the scoped QA school/programme. Use the established
same-origin opaque cookie. Start at `/auth/login`, read
`/auth/session`, obtain `/auth/csrf`, then activate via
`POST /auth/school-admin`. Re-fetch CSRF after activation rotates the
session. The programme's `POST .../curriculum` with
`{"action":"status"}` returns the current adoption and overlays. No
learner gateway, new login, browser token storage or privileged
credential access is needed for this first screen. Browser acceptance
must also show the unbound user's denial and successful logout.

For the full school workflow, a read-only database check on the
isolated DEV instance (process 3124129, exit 0) found 0 curriculum
editions, 0 placements, 0 adoptions and 0 enrolments for the scoped
test programme (the edition/placement counts were global on this DEV
instance). The school-admin route provides programme status and
versioned actions. The S03 learner catalogue/current routes appear
in #389 source and are not mounted at this admin-only origin.

The next S01 input is a source-bound school-admin page serving the
login/status/denial/logout flow on the private origin. S03 DBA/QA owns
the preparation of an authorized synthetic published edition and
placements, an adoption baseline and an eligible synthetic enrolment
for create, independent publish, adopt and explicit upgrade. Use the
existing #389 disposable gateway fixture as the model. The Phase B
admissions were scoped to the two QA administrators. They do not
authorize new curriculum or enrolment seeding on the live target.

### S01 static DEV activation prepared | 7 December 2026

[S01 draft PR #817](https://github.com/MichaelTrueX/SHSLearningStudio/pull/817)
commit `0003c8e9c89f8f77e6b81baad17fabb31ac50656` supplied the
three checksum-pinned static files. Chromium had already exercised
the compiled UI with the real private M01/S03 backend. The
truexdevelopment read-only checkpoint confirmed all staged file hashes,
the exact QA placeholder vhost preimage and its exclusive
`127.0.0.1:18444` listener (process 3185665).

The root operator `services/identity/ops/school_admin_dev_ui_install.py`
(SHA-256 `80b127becdb3038637a569b81246a15d360b6ab6e81e27586731fa058913130d`)
installs only exact static locations in the existing private vhost.
It publishes the root-owned build, keeps a protected copy of the exact
prior configuration, uses an internal index rewrite, and checks the
three HTTPS payload hashes and their CSP/cache headers plus anonymous
BFF readiness. It restores the prior config on failure, even if the
frontend asset or BFF is unhealthy. Nginx is validated before reload.
Its launcher `services/identity/ops/run-private-school-admin-ui.sh` is
SHA-256 `7f9dff43e2e85d840690b2836f6a1ae00b80940ec37fe870283701fd907722d7`.

The actual disposable Nginx test (process 3187910, exit 0) checked
the exact static routes, MIME, CSP, anonymous BFF reachability, internal
index denial, manual rollback, failure-triggered rollback and invalid
configuration refusal before reload. The terminal fixture (3188524,
exit 0) checked approved apply/rollback and refusal without privilege.
Independent bounded source review passed. No privileged live write
has run for this release.

From the owner SSH terminal on truexdevelopment, run
`~/.local/share/run-private-school-admin-ui`. After
`S01_PRIVATE_UI_PREFLIGHT_PASS`, enter `GODKEND` to approve only
the private static-route activation. Expect `S01_PRIVATE_UI_HTTPS_READY`.
On HOLD, read back the route before retrying. The corresponding
manual rollback is `~/.local/share/run-private-school-admin-ui rollback`
with the same attended confirmation and expected
`S01_PRIVATE_UI_ROLLBACK_PASS`. The next browser check should load
all assets from the actual server without route replacement.

### S01 private DEV static route live and verified | 7 December 2026

The owner returned `S01_PRIVATE_UI_HTTPS_READY` for the attended
activation in M01 commit `7a953b8c2fb3a183482dee8aa24f0d45e90d1c9f`.
The exact S01 frontend build is from
[PR #817](https://github.com/MichaelTrueX/SHSLearningStudio/pull/817)
commit `0003c8e9c89f8f77e6b81baad17fabb31ac50656`.
The live listener remained bound only to `127.0.0.1:18444`. All three
Nginx-served files matched the reviewed SHA-256s, expected MIME types,
strict CSP and no-store headers. The internal index URI returned 404
when requested directly (process 3205912, exit 0).

Chromium used the normal private HTTPS address without replacing the
HTML or assets. The real Keycloak login returned to the installed page.
Author and reviewer each saw `qa-v1`, the unbound profile saw a school
administration denial, and all three signed out. The check included
desktop and 390px mobile viewports. Process 3205486 exited 0 with
`S01_PRIVATE_UI_LIVE_BROWSER_PASS status=2 denied=1 logout=3`.
Browser harness SHA-256
`25e4b3ba35e37f746e6f8cedc4cb8020361c09eff4045092684274fadeae4e9d`.

Read-only PostgreSQL after the browser check (process 3206118, exit 0)
confirmed one edition, two placements, one test enrolment, one baseline
adoption, zero active school-admin sessions and zero learner sessions.
S01's private login/status/denial/logout acceptance is complete for
this build. Browser editing, independent publication, adoption and
upgrade remain outside the current page.

### S01 workflow private DEV activation prepared | 7 December 2026

[S01 PR #817](https://github.com/MichaelTrueX/SHSLearningStudio/pull/817)
commit `0a65f0df039e3896c4e5baf0bed089a820fb5baa` is staged on
truexdevelopment. Read-only live preflight process 3232430 confirmed
all three staged SHA-256s, owner custody, the running Nginx/BFF units,
the exclusive loopback listener, and the current status-only page SHA.
The exact current vhost SHA-256 is
`f9f4bef9186a3f4408955fb2042e3f718e71911ed8383205439dc7594f2ced40`.

The existing operator now provides pinned `workflow` and
`rollback-workflow` modes. It rebuilds the two versioned static route
sets from the protected original configuration, verifies the exact
predecessor, and reuses the existing atomic change, reload validation
and rollback. The authentication/proxy blocks remain byte-for-byte
identical. If rollout fails, it restores the verified status-only
build. The same current build is the target of attended rollback.
The operator SHA-256 is
`4f3c53ea219cf265e32a0d883768b31d794c28b47440d37398f8ad199216d862`. Launcher
`services/identity/ops/run-private-school-admin-workflow.sh` SHA-256 is
`5a1da3c893ee30c127fd234142f91ac190a92c2d3e076f545d5ae46567f84ca5`.

Independent bounded source review passed. Actual disposable Nginx
process 3233671 passed workflow install, exact static MIME/CSP and
hash checks, rollback to the previous status page, fault recovery
and refusal of invalid config before reload. The launcher TTY fixture
(process 3234201, exit 0) covered refusal and both approved modes.
No privileged live work was performed for the new build.

On truexdevelopment, from the owner's existing SSH terminal,
`~/.local/share/run-private-school-admin-workflow` runs the root
preflight and asks for `GODKEND` to activate the single static route.
Expect `S01_WORKFLOW_UI_HTTPS_READY`. Send the last marker on HOLD and
verify live state before retrying. An approved manual rollback uses
`~/.local/share/run-private-school-admin-workflow rollback` and expects
`S01_WORKFLOW_UI_ROLLBACK_PASS`. The staged live browser harness
(SHA-256 `1ecb12f67c1ba9686a0688bf5b097b6fe05739fd68934fa060016bcc61e9bbdb`)
tests new controls, status, denied access and logout without writing
curriculum state. A live create/publish/adopt/upgrade run would require
separate authorization for its persistent synthetic history.

### S01 workflow live private DEV read-only verification | 7 December 2026

The owner returned `S01_WORKFLOW_UI_HTTPS_READY`. The installed UI is
the exact [S01 PR #817](https://github.com/MichaelTrueX/SHSLearningStudio/pull/817)
build at `0a65f0df039e3896c4e5baf0bed089a820fb5baa`. The Nginx listener
remained exclusive to `127.0.0.1:18444`. The live vhost SHA-256 was
`907f02e2c7c107d217904dbbe514fcde319849f4463be618a39cf387f89a9b6d`.
All three HTTPS payloads matched their pinned hashes, MIME types, CSP
and no-store headers, and direct access to the internal index returned
404 (process 3251344, exit 0).

Chromium loaded the normal private HTTPS URL without intercepting assets.
Both admitted profiles saw `qa-v1` and the draft control, the unbound
profile was denied, and all three profiles signed out. Process 3250929
exited 0 with `S01_WORKFLOW_UI_LIVE_READ_ONLY_PASS status=2 denied=1 logout=3`.
The browser harness (SHA-256
`1ecb12f67c1ba9686a0688bf5b097b6fe05739fd68934fa060016bcc61e9bbdb`)
allows only status requests on the curriculum API. The subsequent
read-only SQL check (process 3251451) verified one edition, two placements,
one test enrolment, one baseline adoption, zero overlays or pin events,
zero active admin sessions and zero learner sessions.

The live private workflow front end has read-only acceptance. Live
create, publish, adopt and upgrade have not been exercised. Existing
isolated browser and disposable S03 gateway evidence covers those
actions. A live write run needs separate authorization for persistent
synthetic history.

### One attended live S01 QA write run prepared | 7 December 2026

The scope is QA ONLY school A / program A, the `qa-v1` edition and
the one existing synthetic enrolment. The run creates exactly one
reorder draft as author, publishes it as the separate reviewer,
takes it into use as author and explicitly upgrades that test
enrolment. The existing enrolment must remain pinned to the original
adoption until the upgrade. The unbound profile is checked before
all writes. This test keeps its synthetic overlay, adoption and pin
history. No real learners, other programmes, production changes or
cleanup of immutable records are within its scope.

Operator source `services/identity/ops/check_s01_workflow_live_write.cjs`
SHA-256 `38b1aa1fc831638921695b7134514e559bd42e3060b64f8a5dc0c8c4862a3e3a`. Its owner launcher
`services/identity/ops/run-s01-workflow-live-write.sh` SHA-256 is
`325f0adabc4503891c6adaa984b771501f281dfd6bc648827d3af66d46e41062`.

The harness pins installed vhost and served files, checks the exact
DEV database and pristine QA data, and requires both test grants to
remain valid for at least 15 minutes. It requires owner TTY approval
and the exclusive S03 window. For each actor it checks the exact
Keycloak form action and client, allows only a same-origin GET-style
authorization callback after credential submission, and permits only
one matching browser POST per authorized workflow step. It rechecks
the pristine data with both admin sessions open before consuming
the single durable private attempt marker. Separate read-only SQL
checks verify the persisted draft, independent reviewer, adoption,
old enrolment pin, upgrade event and final zero active sessions.
HOLD does not retry or remove committed QA history. Session cleanup
is attempted independently on failures.

Independent bounded source review passed for the exact harness.
The isolated route-policy assertions and the real browser login,
denial, logout and two-session pre-write check all passed
(process 3266871, exit 0); no mutating request slot was opened in
that check. The exact staged launcher passed the live read-only
preflight and a real TTY refusal test (process 3267449, exit 0).
Refusal created no attempt marker and committed no fixture change.

In the owner SSH session on truexdevelopment, run
`~/.local/share/run-s01-workflow-live-write` during the exclusive
S03 window. It runs its preflight and prompts for `GODKEND` for this
one scoped run and retention of its synthetic history. On success the
last marker is `S01_WORKFLOW_LIVE_WRITE_PASS`. On HOLD send the last
marker and leave the attempt untouched for read-only reconciliation.
`--preflight` is available before a run and does not create the
marker. Live write acceptance is still pending at this checkpoint.
