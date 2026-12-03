<!--
File: docs/operations/m01-school-admin-integration-20261204.md
Purpose: Record the complete M01 STR-015 source implementation, actual DEV
         validation, retained authentication boundary and remaining live gates.
Related: services/identity/identity_bff/{school_admin,school_admin_views,views}.py;
         services/identity/config/{settings,urls}.py;
         services/identity/ops/school_admin_sessions.sql.review;
         services/identity/tests/{test_school_admin,run_school_admin_pg16}.py;
         docs/adr/0003-keycloak-bff-and-native-authentication.md.
-->

# M01 STR-015 school administrator integration

## Current result and accountable scope

**Source implementation and focused synthetic DEV validation completed on
4 December 2026. The feature remains OFF by default. No live school-admin
route, database installation, real school account or production release is
claimed.**

M01 implemented the identity/session resolver requested by
[platform Issue238](https://github.com/MichaelTrueX/omnilyzer-platform/issues/238#issuecomment-7347939615).
The earlier handoff asking S03 to implement this missing M01 component is
superseded by this source delivery. GitHub source and this evidence record
are authoritative; no background memory or automatic cross-chat activation
is implied.

Source bases:

- Platform main: `0a11c9475c94a819cd6b9464dc9b25075fb9d68d`.
- S03 PR389: `766ec10c557ecff67093d660cdd6b101aadf5aaa`.
- Historical protected identity definition, retained S03 PR230:
  `52b9d83bae2506c35cde5e466c206d00305197c4`.

The existing Python Django BFF owns the browser integration. The existing
SQL110 curriculum functions retain business rules, HMAC verification,
receipts, independent publication review and school authority. No new
JavaScript service, second identity provider, generic framework or dependency
was introduced. The unmounted legacy SHS routes are not used.

## User journey and acceptance boundary

An already authenticated, verified school administrator selects an
organization/program, refreshes the same signed OIDC identity through the
existing BFF, and receives a short-lived server-held administrator
capability. A genuine school membership is required. A learner cookie,
enrollment, numeric interpretation of OIDC subject or supplied role does
not confer administrator access.

After session/CSRF rotation, the administrator can request the existing
status, create, publish, adopt and upgrade operations. The browser retains
its existing opaque HttpOnly identity cookie. An encrypted random admin
secret stays in the existing Django session; only its SHA256 is stored in
the private Sumlaude table.

Acceptance requires all of the following:

1. Exact issuer plus complete opaque subject resolves through the existing
   immutable identity link.
2. Current administrator authority belongs to the requested school/program.
3. Session, identity, user, school, program and membership revocation cannot
   overtake a protected operation; receipt replay rechecks that authority.
4. Missing, foreign or stale session CSRF and incorrect exact Origin fail.
5. Identical create retries have one effect; changed-scope retries fail.
6. Expiry after a lock wait rolls back the entire operation.
7. A failed Django persistence/COMMIT cannot deliver a new usable capability.
8. The existing learner/onboarding routes and token storage remain compatible.

These criteria passed on the explicitly synthetic test boundary described
below. A real signed-provider browser journey with an authorized school
administrator remains a separate live acceptance condition.

## HTTP contract

Both routes require HTTPS on exactly `https://app.sumlaude.com`, the existing
Django session cookie, exact Origin and the masked token from `GET /auth/csrf`
in `X-CSRFToken`. Successful application responses are private, non-cacheable
JSON. Earlier middleware denials retain the existing Django error responses.

| Method and path | Body and behavior |
| --- | --- |
| POST `/auth/school-admin` | Exactly `organizationId` and `programId`. Refreshes and verifies the same OIDC identity, checks real authority, rotates the Django session and CSRF secret, returns `schoolAdmin`, `csrfResetRequired` and `expiresAt`. |
| POST `/api/valoria/school-admin/organizations/{organizationId}/programs/{programId}/curriculum` | The strict existing S03 five-action request contract. URL IDs select resources; they never supply authority. |

The frontend must retrieve a fresh CSRF token after activation/refresh.
No actor, issuer, subject, role, database connection or attestation key is
accepted as trusted browser input. The response never returns an OAuth
token or administrator-session secret.

Status follows the actual SQL109 schema: an adopted edition's
`effectiveFrom` may be null. The unused TypeScript adapter's stricter string
projection is not copied into this Python implementation.

## Transaction and session lifecycle

Each curriculum request uses one separate restricted connection, explicitly
selects `sumlaude_curriculum_admin_api`, and verifies the real database and
login privileges. On that same transaction it:

1. Locks the digest-bound administrator session and exact immutable identity
   link, then calls the existing school-actor locking function.
2. Signs and executes the appropriate existing SQL110 operation.
3. Validates the returned projection before it can be disclosed.
4. Rechecks session expiry/authority after possible advisory or receipt waits.
5. Commits only after all checks pass.

The SQL candidate rejects shared learner/old-issuer connections, owner
memberships, combined issuance/execution memberships, raw protected-table
access, database TEMP, schema CREATE and an existing temporary schema.
The TEMP denial protects the existing SQL110 search-path boundary without
amending the already-applied migration.

All existing BFF session writers use the same Django-row lock when the
feature is enabled: login, callback, CSRF, age choice, guardian continuation,
refresh and logout. A waiting request reloads the current session and CSRF
secret. Actual CSRF and Session middleware response processing completes
inside that lock. `SESSION_SAVE_EVERY_REQUEST=False` prevents a delayed outer
middleware save from overwriting newer session state.

A rejected provider refresh or changed identity revokes the existing product
capabilities and clears the local identity. Logout also revokes the admin
capability before flushing. Failed final persistence or outer COMMIT
compensates newly issued capabilities and discards the success cookie.

## Inert SQL and configuration

`services/identity/ops/school_admin_sessions.sql.review` is an additive,
unregistered installation candidate. It is not automatically run at startup
or by an existing migration pipeline. Applied migrations108-110 are unchanged
and must not be replayed. Candidate111 must supply its reviewed five-function
administrator capability first.

The candidate reuses the existing identity owner/link, adds one private
FORCE-RLS digest table and one NOLOGIN issuance capability, and defines three
narrow functions: issue, revoke and lock. It creates no actual login,
membership, key, identity link, school or student record.

| Setting | Requirement |
| --- | --- |
| `SUMLAUDE_SCHOOL_ADMIN_ENABLED` | Defaults to `0`; only exact `0` or `1`. |
| `SUMLAUDE_SCHOOL_ADMIN_ISSUER_DSN` | Separate restricted login with only the issuance capability. |
| `SUMLAUDE_SCHOOL_ADMIN_DSN` | Different restricted login with only the curriculum execution capability. |
| `SUMLAUDE_SCHOOL_ADMIN_KEY_HEX` | Separate protected 32-byte SQL110 administrator HMAC key; never browser or learner-service data. |
| Existing `OIDC_ISSUER` | Exact shared production issuer, `https://login.omnilyzer.ai/realms/omnilyzer`, when this feature is enabled. |

There is no environment-secret fallback, shared pool or automatic user grant.
Current ADR0003's server-held tokens and opaque cookie contract is retained.
The owner's generic localStorage instruction conflicts with that accepted
contract; the owner was asked to confirm retaining the existing model.
This delivery does not authorize or implement a browser-storage migration.

## Actual validation

Executed as the existing unprivileged `omnigpt@omnilyzerdev` in an isolated
worktree. Existing foreign checkout changes were preserved.

| Validation | Observed result |
| --- | --- |
| Focused current identity regression | **125 tests passed**, including all 19 new browser/input cases and existing OIDC, adult choice, canonical host, formative, reveal and guardian modules. |
| Disposable PostgreSQL16.15 integration | **15 tests passed, exit0** using actual separate restricted logins, original SQL109/110, real HMAC/receipts, real Django PostgreSQL sessions and actual blocking/rollback behavior. |
| Product revocation races | Seven distinct row-lock races passed: session, identity link, user, membership, organization, program and legacy multi-role row. |
| Middleware failures | Actual SQL failure at final save and an actual deferred COMMIT failure both compensated the new capability without delivering a new cookie. |
| CSRF concurrency | Stale POST and GET waited behind refresh; POST failed, GET used the new secret, and delayed outer middleware did not overwrite later state. |
| Publication separation | Self-publication failed; a second synthetic administrator published successfully. |
| Cleanup | Every temporary test cluster and the earlier empty preparation cluster was stopped; test clusters were removed. |

The PG harness verifies four full upstream Git blobs before loading its
fixtures. It reproduces SQL111's five administrator grants, not its unrelated
learner-preview code. Its learner-issuer prerequisite is an uncalled
signature/ownership fixture. The OIDC provider and existing learner issuer
are explicitly mocked for HTTP scenarios. The administrator issuance,
SQL functions, authority checks, HMAC, receipts, sessions, locks and rollback
are real.

This is **reduced synthetic schema evidence**, not real production-schema
parity, a live provider browser acceptance or an independent human approval.

An exploratory broader identity-suite run reported 313 tests, with 310
passes, one skip and two environment errors in unchanged optional offhost
backup CLI tests. Both errors are `PermissionError` when those tests inspect
the operator laptop's hardcoded `/home/trust/.cache/.../age` path from this
restricted DEV account. No permission was widened and those tests were not
silently skipped or changed. The later final focused run above covers all
affected authentication modules; a fully green broad suite is not claimed.

### Reproduction

With the existing pinned identity requirements installed, run the new
browser tests from `services/identity`:

```bash
python -m unittest discover -s tests -p test_school_admin.py -v
```

Run actual PostgreSQL validation with the four pinned S03 files present:

```bash
python services/identity/tests/run_school_admin_pg16.py \
  --postgres-bin /absolute/path/to/postgresql/16/bin \
  --source-root /absolute/path/to/pinned/s03-inputs
```

The harness requires the approved unprivileged DEV host, PostgreSQL16.15,
private owned scratch storage and a fresh socket-only cluster. It has no
connection argument for an existing database and cannot target PROD.

### Tested executable source hashes

| File under `services/identity/` | SHA256 |
| --- | --- |
| `identity_bff/school_admin.py` | `38bc4190dd47fd96f648866a5608986042343571bc85fb836b42f102da9f167b` |
| `identity_bff/school_admin_views.py` | `571aa855caf01c58f979b46fbac7affbd67c2ac862c00ec079232bd3625eb0a3` |
| `identity_bff/views.py` | `75d6a9c7d90ac2317b31586c0a803c8045f89e051918c12629bc67025e541759` |
| `config/settings.py` | `caf424c294b5cfc727768f4eaaa0a89c7b9b443841adcdbad6e622fae86d00fd` |
| `config/urls.py` | `86846901c9351b4f2e0e81434d4d3ce7d0a2a3835750e7f5b9a2978072fae744` |
| `ops/school_admin_sessions.sql.review` | `6ca2b1d5e5e258b0000a1fd42ccd5719960847698c31a37ce540fdceb5c0f0c4` |
| `tests/run_school_admin_pg16.py` | `69f4aee593a8f0f72ddfe9e95125f9af2827f0ee196af8962423e1b1ef105758` |

## Remaining live delivery gate

The next concrete deliverable is a reviewed DEV activation of these exact
sources with the separately authorized database capabilities/key and a real
approved school-admin identity. The existing Task013/014 release and
immutable-source controls remain applicable. Existing installed release
operators, source pins and root-owned paths were not patched.

Before live activation, the accepted authentication-model conflict must be
resolved, the candidate SQL/actual target schema and least-privileged
provisioning must receive the applicable independent DBA/security review,
and the approved existing release path must stage the exact candidate.
Then verify the real signed-provider browser journey on a reachable private
DEV URL before any owner-approved promotion of identical signed bytes.

This source change names no invented reviewer or operator and carries no
authorization to obtain hidden credentials, create real school authority,
merge protected main, enable a public route, execute privileged SQL or
promote PROD. M01 owns the remaining integration; no request to another
unnamed chat replaces that responsibility.
