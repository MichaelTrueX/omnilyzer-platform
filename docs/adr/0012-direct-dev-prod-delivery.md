<!--
File: docs/adr/0012-direct-dev-prod-delivery.md
Purpose: Record the two-server development, owner preview and immutable release decision.
Related: AGENTS.md, docs/adr/0006-immutable-oci-deployment-and-promotion.md,
deployment/direct_dev_prod_preflight.py, deployment/analytics_direct_admission.py,
deployment/analytics_direct_release.py, deployment/controller.py (historical),
docs/operations/dev-prod-direct-delivery.md.
-->

# ADR 0012: Direct DEV to PROD delivery without a STAGING environment

- Status: Proposed (Product Owner direction approved 2026-11-16; repository review pending)
- Date: 2026-11-16
- Amends: [ADR 0006](0006-immutable-oci-deployment-and-promotion.md) only for environment count and required predecessor.

## Context

Omnilyzer is operated by one owner, with omnilyzerdev available for
development and backups and truexmainserver serving production. The historical
Task007 DEV -> STAGING -> PROD experiment introduced an additional, mandatory
promotion step despite the absence of a separate, operationally needed staging
server. The owner wants to see functional changes on DEV while they are being
made and release to PROD when satisfied.

## Options considered

- Continue a three-stage chain: rejected as unnecessary owner overhead,
  without evidence that a permanent STAGING host improves this product.
- Develop directly on PROD: rejected due to customer impact, identity/data
  exposure, unreproducible source edits and difficult rollback.
- Use existing DEV and PROD only, with an immutable signed release boundary:
  selected. No third host, orchestration system or generic preview framework.

## Decision

1. **DEV (omnilyzerdev)** is the only development and backup host. The
   accountable feature chat develops there, presents incrementally working
   private browser/API views, and runs focused checks. Code changes are not
   falsely described as visible until the DEV application was actually
   reloaded/deployed and observed in a browser.
2. **PROD (truexmainserver)** receives the exact previously verified DEV
   source/release identity, signed OCI manifest digest and associated evidence
   only after explicit Product Owner approval. No rebuild or source edit on
   PROD, no public exposure of unapproved DEV work.
3. The promotion prerequisite for PROD is an exact matching **DEV success**
   event, never a STAGING success. Version, source SHA, OCI repository and
   manifest digest must all match. The existing production approval policy
   remains true; signed Task013/Task014 admission, security, authentication,
   tenant isolation, readiness, migrations and rollback remain unchanged.
4. A former STAGING environment definition and audit/schema vocabulary may
   remain disabled for historical compatibility. They are not an operational
   deployment environment and are not required before PROD.
5. Existing private DEV runtime stays pinned and healthy. A live DEV preview
   uses the already-approved private access path and/or a separately accepted
   private route. Development may not patch the running signed container in
   place; a fresh development build/deploy is required for changes to appear.

## Consequences

One fewer environment, no independent STAGING maintenance or release approval.
The owner can review an actual DEV experience during feature delivery. DEV
acceptance and PROD runtime configuration are different things: production
still requires independent secrets, health, backups and a final owner GO.
Source-only policy changes do not activate an unconfigured PROD executor.

## Security implications

Do not weaken digest/signature checks, independently owned systemd/NGINX
boundaries, OIDC, session and CSRF controls, tenant RLS, CSP/CORS, backups,
auditable one-shot release authority or rollback. DEV previews must be
private and use no production credentials/customer data. A deliberate
production release approval is retained even without STAGING.

## Operational implications

Use one accountable development/release chat, one GitHub PR per meaningful
feature, one working DEV preview and one production promotion decision.
Automation reuses Task013/014, not a new pipeline per version. Existing
signed Analytics 0.16.0 on DEV proves DEV acceptance only; its separate
PROD environment has not been activated by this decision.

## Migration and rollback implications

The present change adds a separate, pure, read-only
`deployment/direct_dev_prod_preflight.py` which requires exactly one
matching DEV audit success and ignores historical STAGING events. It is NOT
a privileged deployment operator or authorization. The installed original
DEV Task014 `controller.py`, `policy.py` and disabled legacy
`deployment/environments/prod.json` remain byte-identical, preserving
their historic exact-source receipts and source-handoff tests. The legacy
controller's old STAGING policy is NOT used for a new PROD release. A future
owner-approved PROD release adapter must bind real signed evidence, trusted
DEV receipts, runtime credentials, readiness and rollback to the new
preflight before activation. No current PROD deployment is authorized.
Application rollback remains the retained signed digest and compatible data.

## Analytics direct release pilot

The proposed Analytics operator separates an ordinary application release
from deployment-platform setup and repair. [The direct transaction](../../deployment/analytics_direct_release.py)
serializes one digest switch per host. [Target admission](../../deployment/analytics_direct_admission.py)
uses the original Task013 verification through the installed reviewer,
a separate signed application-only target approval, and signed DEV functional
evidence for the identical PROD artifact. The approval binds the current
rollback digest and its original Task013 evidence. It expires within fifteen
minutes. The installed reviewer must also attest that the rollback release
was previously accepted on that host. The protected DEV policy can approve
a DEV target automatically. The owner has one explicit PROD decision.

The disabled [PROD Compose adapter](../../deployment/analytics_direct_compose.py)
uses the existing isolated, rootless Analytics profile and two locally
available digest-pinned images. It changes one application service. The
authenticated functional probe and existing stage gates belong to the
reviewed host installation. The transaction writes one durable outcome
per approval. It returns the recorded outcome on replay and blocks all
new releases when a previous mutation has an uncertain result. An unhealthy
candidate triggers rollback only after a completed switch and verified
candidate identity under the application-only, rollback-compatible approval.

This increment is source and disposable test evidence. The existing
production configuration stays disabled. Live adoption requires the
existing protected Task013 trust roots and registry access, a reviewed DEV
runtime and signed functional receipt producer, a trusted PROD approval
and probe, and separate operator installation and cutover authorization.
The source-only single-slot adapter does not satisfy the existing PROD
inactive-slot acceptance gate. Resolve the switch design and capacity for
that gate before approving live promotion. Preserve the existing release
path during that decision and any in-flight release.

The disposable Compose lab exercises two real container replacements,
a functional failure with verified rollback, and replay against four
synthetic OCI images. It binds the HTTP probe to the exact running container
and uses a unique Compose project, a loopback fixture registry and no public
app port. Run on a dedicated Docker test host with a static amd64 BusyBox.

```sh
OMNILYZER_DIRECT_COMPOSE_LAB=1 python3 -B -m unittest \
  deployment.tests.test_analytics_direct_compose_lab
```

Pilot acceptance on authorized hosts requires two ordinary versions through
the same operator, one failed DEV functional probe with verified rollback,
and rejection of duplicate or ambiguous operations. Record elapsed time,
active work, tokens and failure cause for comparison with prior routine
releases.

### Routine release administration

Reuse the [existing measurement record in issue #281](https://github.com/MichaelTrueX/omnilyzer-platform/issues/281#issuecomment-6914004314),
not another checklist, issue, service or reporting framework. For each of
two ordinary comparable releases, record the exact source and digest,
actual acceptance outcome/receipt, active administration minutes (including
operator and owner interventions), owner relay count, elapsed time and
any failure/retry cause. Keep initial installation and exceptional recovery
separate from routine release work; passive waiting is not active work.

The [historical execution timings](https://github.com/MichaelTrueX/omnilyzer-platform/issues/281#issuecomment-7381260500)
do not establish active administration minutes. The 90% reduction target
is `NOT_MEASURED` until a nonzero observed same-scope former-process baseline
and two actual comparable accepted releases exist. Calculate the reduction
as `100 * (baseline - mean(new active minutes)) / baseline`. Synthetic
tests, fewer copied fields, shorter execution and elapsed waiting cannot
substitute for that measurement.

### Private DEV host pilot

[The dedicated Compose profile](../../deployment/runtime/dev/analytics.compose.direct-pilot.yaml)
inherits the reviewed Analytics service hardening and selects its own
project, loopback-only port 3147, external isolated database network and
file secret directory. It requires an isolated synthetic dataset and
an authorized test account. The existing DEV database network, secrets,
slot project and ingress are outside the pilot.

[The read-only preflight](../../deployment/analytics_direct_pilot_preflight.py)
compares the effective Compose configuration to the reviewed DEV service.
Invoke `render-review DIGEST` to validate the exact planned OCI reference.
Invoke `host-review` on omnilyzerdev to observe pilot path metadata, socket
metadata and loopback availability. These checks leave the decision HOLD.
They provide no registry, release-signature, secret or database authority.

First live candidate is the existing signed Analytics 0.16.1 from
[Task013 run 44025756074](https://github.com/MichaelTrueX/omnilyzer-platform/actions/runs/44025756074).
The earlier owner source approval and the original signed artifact remain
evidence inputs. A host-side pilot still needs a trusted, read-only handoff
of the Task013 evidence and OCI artifact, a reviewed separate synthetic
database and secret custody, an installed DEV admission authority, and
specific permission to install and start that pilot. Functional acceptance
must use the existing Workspace and report journey with the test account.

[The release-pinned handoff check](../../deployment/analytics_direct_pilot_evidence.py)
accepts the exact OCI manifest bytes and the original Task013 evidence archive.
It reuses the existing owner-source, Sigstore and OCI verifiers, and requires
the published 0.16.1 run, product commit and digest to match. The existing
OCI signature verifier still requires authorized read access to Zot.
A successful review is evidence for the separate DEV pilot GO.

For subsequent ordinary versions, `review_task013_handoff` in the same
module derives the release identity from the original owner-approved signed
evidence and verifies that the exported manifest bytes match the exact
signed OCI reference. No per-version source edit or unsigned version/digest
argument is needed. The first-pilot wrapper still requires the exact
0.16.1 version, run, source and digest. Both return read-only evidence,
not target approval. Real protected host admission, prior accepted rollback,
signed DEV receipt production and PROD inactive-slot acceptance remain
separate prerequisites. This source-only change does not alter Task014 HOLD.

The same bounded Compose transaction now has a separate source-only
`AnalyticsDevPilotCompose` adapter for ordinary updates of an **already
accepted** pilot. It cannot create the first baseline. It fixes the target
to omnilyzerdev, UID/GID 991, the reviewed rootless socket and the exact
two Compose files. The pilot's root-owned outer custody must provide a
separate mode-0700 journal directory owned by UID991; the read-only
preflight reports that directory separately. Both stages retain their own
host guards, signatures and target profiles. No live caller is installed.
Provisioning the synthetic database, baseline, private secrets, functional
probe and DEV policy remains subject to the independently reviewed pilot
installation. PROD's existing inactive-slot gate is unchanged.

### Durable unsigned DEV acceptance

The ordinary transaction now records a canonical v2 DEV acceptance payload
in the same SQLite commit as the successful functional outcome. The payload
binds the exact source, OCI digest, Task013 version, originating run and
signed manifest hash, and the consumed DEV approval ID. It is returned only
after durable completion. Rollback, PROD execution, incomplete transactions
and historical replay produce no new payload. The signed PROD consumer
checks the exact Task013 identity as well as the existing DEV signature
and owner target approval. The first-pilot baseline is not created by this
ordinary-update path.

This is unsigned local evidence, not a signature, deployment authorization
or an installed receipt signer. The independently reviewed protected DEV
receipt publisher must still authenticate the journal, actual functional
probe and installed authority before signing. No private key is accessed
or created here. The new journal binding deliberately denies incompatible
historical bindings rather than silently migrating them; the direct pilot
is not installed and no existing Task014 replay journal is changed.

### Private Analytics product journey

The source-only `AnalyticsDevPilotCompose.with_fixture` uses the existing
Analytics login, current-user, Workspace list, scoped summary and logout
API, rather than accepting readiness alone. Its fixture requires one
synthetic example.invalid account, one owned Workspace with a known nonempty
report and a distinct foreign Workspace. The fixed Node program runs in
the exact observed pilot container as UID/GID 10001 and requests only its
own loopback. Fixture credentials travel through stdin, not argv or logs.
It checks unauthenticated denials, authenticated identity and report values,
foreign Workspace denial, then logout and session revocation. A known
failure returns false; uncertain execution/login/cleanup raises HOLD.
The existing Compose adapter still checks container/digest identity before
and after the probe. The production adapter and signing authority remain
unchanged. This source does not create or authorize the fixture, start the
pilot, or establish actual DEV acceptance. The independently reviewed host
installation must supply the trusted synthetic account and dataset and
qualify the exact transport on the real signed image.

`prepare_synthetic_report_events` uses the existing validated `PilotFixture`
as the single source of truth for the owner report's pageviews, distinct
sessions and one QA path. It prepares only deterministic, target-free event
payloads in memory, matching the pinned product's Workspace event/summary
contract. It does not print credentials, select a database or Workspace,
or insert events. The approved installation must create the distinct owner
and foreign Workspaces and apply the plan exactly once to a fresh isolated
synthetic owner dataset within the report's seven-day window. Generating
the payloads neither provisions accounts nor establishes DEV acceptance.

### Verified publication of a DEV receipt

The disabled `release_verified_pilot` entry point in
[Analytics admission](../../deployment/analytics_direct_admission.py) fixes the
private journal and constructs the existing fixture-bound DEV adapter. The
installed target approval and receipt verification keys must be distinct.
Both public signer files live under the existing protected pilot trust
directory as `target-allowed-signers` and `receipt-allowed-signers`.
The read-only host check reports their accessibility. Only original signed
Task013 and previously accepted rollback evidence may be supplied by the
independently reviewed host installation.

A fresh successful functional check commits the unsigned v2 receipt and a
pending publication together. Under the same release lock, the publisher
checks that committed record and the exact running container. It sends only
the approval ID to an independently protected attestation provider, verifies
the returned OpenSSH signature over the original bytes and checks the same
container again. It reads back the complete joined record before committing
and returning the detached signature. PROD still requires its own owner
approval, the matching DEV audit event and the existing inactive-slot checks.

The provider must independently establish the approved installation, consumed
approval, real functional result and committed identity. It must reject replay
and use a bounded, read-only observation without acquiring a second release
or database write lock. The UID991 journal alone cannot authorize a signature.
No private key belongs in this worker. Provisioning and qualifying that
provider remain separate live work. No service or caller is enabled here.

An uncertain publication preserves the deployed outcome and blocks further
updates for reconciliation. Never rerun activation or reissue a signature
from an old row. A verified rollback or historical replay yields no signature.

### Reusable unsigned DEV target draft

`prepare_unsigned_dev_target` in the existing admission module derives all
nine target fields from the candidate and rollback Task013 review identities,
the fixed DEV-only scope and the existing fifteen-minute maximum lifetime.
No per-version hand-copying of approval fields is needed. The returned bytes
are canonical and inert; the review projections and the draft alone prove
neither authentic original evidence nor prior host acceptance. The protected
policy must still independently establish both before signing. The existing
signature consumer, manifest binding, expiry checks and one-shot transaction
retain authority. No CLI, signer, privilege installation or release caller
is added, and there is no PROD draft or change to HOLD.
