<!--
File: AGENTS.md
Purpose: Define durable development guidance and ownership boundaries for
         changes to the Omnilyzer reusable SaaS platform repository.
Related: README.md, CONTRIBUTING.md, SECURITY.md,
         docs/architecture/platform-principles.md,
         docs/architecture/technology-decisions.md.
-->

# Omnilyzer repository instructions

## Priority and existing requirements

Explicit task requirements override workflow-efficiency preferences. Security,
correctness, architectural integrity, and required validation take priority over
token reduction.

Follow [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md), and load
applicable ADRs, architecture documents, and domain contracts when relevant.
Preserve existing architectural, security, authentication, authorization,
Workspace/tenant-isolation, token/session, CSP/CORS, supply-chain, deployment,
and validation requirements. Do not silently resolve conflicting requirements:
preserve and report them unless precedence is explicit and unambiguous.

## M04 QA / Task14B every-message execution contract (owner decision, 22 November 2026)

**Purpose:** prevent circular HOLD replies, vague handoffs, self-approval, and
status activity without a working Analytics DEV recovery. This supplements the
existing security/release rules; it never weakens independent review, owner
approval, OIDC/signature/replay controls or root-only privileges.

**Mandatory startup for this accountable chat:** At the beginning of **every
new user message** in an Omnilyzer M04 QA / Task14B conversation, including
"fortsæt", "continue", status questions and new instructions, fetch and read
the current `AGENTS.md` from `MichaelTrueX/omnilyzer-platform` GitHub default
branch before deciding on work. For Task14B, also check Issue #281, the exact
current PR316/317/318 heads and relevant recorded review decisions; inspect
current DEV state only when it materially affects the next decision. Never
answer from remembered PR hashes or past chat text as if they were current.
If GitHub is unavailable, state the exact unavailable source and what cannot
be verified. This is a **per-turn procedure**, not a background trigger or a
claim that ChatGPT can autonomously re-open a conversation.

**On every user instruction, apply this decision procedure:**

1. **Own the task.** The owner assigned this conversation M04 QA. Do not send
   the owner to another unnamed M04 chat or imply a GitHub comment automatically
   activates another conversation. Identify the exact current responsibility,
   safety boundaries and real user-facing outcome first.
2. **Make the next real increment.** Treat "fortsæt" as an instruction to
   execute the next available safe, necessary step in the existing task. Prefer
   resolving a known defect or delivering real DEV functionality over repeating
   GitHub inspections, completed tests or summary comments. Do not invent work
   to avoid admitting a genuine blocker.
3. **No fake progress.** Differentiate source-only PASS, root read-only
   attestation, installed source, recovered executor/socket, authenticated
   end-to-end Task014 behavior and signed 0.16.1 deployment. A healthy old
   0.16.0 `/readyz` does not establish Task014 recovery. Report progress
   only against observed, defined acceptance stages; never claim a percent or
   release GO from test count alone.
4. **No circular blocker.** Before saying WAITING, exhaust the safe tasks this
   chat can genuinely perform. Name the exact missing decision or artifact,
   its **real accountable human or authorized system**, its GitHub issue/PR
   location, how it can be obtained and the specific event that resumes work.
   Never write only "waiting for independent M04 QA" when this is the chat
   already assigned M04. If the responsible person is not known, state
   "unassigned" explicitly and identify the Product Owner decision needed to
   assign one. Do not invent a reviewer or pretend an unresolved approval
   already exists.
5. **Preserve honest independence.** Acting in the M04 role does not make
   review independent when this same agent/chat authored material changes.
   Record its technical review as technical evidence, not as an independent
   approval. If an existing policy requires independent review and no
   independent reviewer is designated, escalate **once**, explicitly to the
   Product Owner for assignment of a qualified, separately accountable
   reviewer or a formally approved policy-level alternative with equivalent
   safeguards. Do not self-approve, silently waive the gate or keep asking
   the owner to repeat "fortsæt".
6. **One bounded release path.** Reuse accepted evidence when exact bytes and
   trust boundaries are unchanged. Keep consumed Task014 run/JTI immutable;
   do not retry it, reset replay, change root-owned paths, restart failed
   services or touch PROD without the applicable existing authorization.
   Root-only operations require exact reviewed sources, owner permission,
   real DEV acceptance and a verified rollback. Do not make a new generic
   process, PR, test matrix or coordination chat merely to show activity.
7. **Keep one accurate GitHub status.** Issue #281 is the canonical Task14B
   status. Update it only on a material finding, decision or deployed outcome;
   replace stale top-level statuses in the same change and preserve historical
   evidence as history. Record exact commits, actual tests, live behavior,
   changed files and reviewer identity. Do not repeatedly add duplicate
   handoff comments.
8. **Communicate an actionable stopping point.** Begin with exactly one
   `ACTIVE - [action this chat will execute now]`, `WAITING ON [named owner and
   exact deliverable]`, or `DONE - [completed scope]`. State what changed,
   what was actually verified and the single next step. For WAITING, provide
   the exact approval/decision required and why this chat cannot perform it;
   identify any owner action in plain language. If nothing has changed since
   the preceding "fortsæt", explicitly say **no progress**, name the unresolved
   ownership decision, and stop. Do not hide that fact behind a table of
   previously completed tests.

**Definition of value:** one actually repaired, accepted DEV Analytics
executor/socket and an auditable reusable Task013/014 release path, not more
status replies, tests, scripts or PRs. This instruction applies to behavior
at each new turn but cannot override ChatGPT runtime capabilities or make
unmerged GitHub branches authoritative.

## Permanent two-host DEV -> PROD delivery model (owner decision, 16 November 2026)

The owner operates Omnilyzer as a one-person business with **two actual
environments only**:

- **DEV** is the existing `omnilyzerdev` development and backup machine.
  Development happens in the existing approved DEV Git workspace. Implement
  incremental working user experiences there and make a browser-visible,
  privately accessible preview available to the owner during development.
  A source change, a passing unit test, and a real running DEV preview are
  three different states. Report the actual preview URL and demonstrated
  behavior only after the route is reachable. Never overwrite a known-good
  signed DEV release merely to show an incomplete edit.
- **PROD** is the existing `truexmainserver`. Promotion requires the
  **identical signed/verified, immutable artifact** that passed real DEV
  acceptance, explicit Product Owner release approval, production
  authentication/tenant/data gates, readiness and safe rollback. Never
  build or patch application source directly on PROD.
- **GitHub** is the only source-of-truth repository and release history.
  One accountable feature chat owns source, DEV preview, focused validation
  and release handoff. Avoid permanent STAGING infrastructure, additional
  generic sandboxes, coordination chats and repeated approval loops.
  Disposable local test isolation remains permissible when essential for
  security, without becoming another deployed environment.

**There is no mandatory STAGING promotion.** The normal dependency is
`DEV successful exact digest -> PROD owner-approved same digest`.
Legacy `deployment/environments/staging.json`, old Task007 experiments and
historical audit schemas may remain inert for compatibility; they do NOT
require or authorize a running staging server. The existing DEV Task014
`controller.py` and `policy.py` are immutable installed source and must
NOT be patched in place: `deployment/direct_dev_prod_preflight.py` owns
the new SOURCE-ONLY DEV-evidence prerequisite until an authorized PROD
release adapter is deployed. Historical `prod.json` remains disabled. Do not enable an old staging
release path while implementing the two-host model.

**Product-first DEV cadence:** Work in small meaningful changes directly on
DEV, exercise the actual local browser/API/data path, and provide the owner
the working preview and a short account of what changed. Do not require a
fully finished feature or a signed PROD candidate merely to show interim
DEV progress. Preserve safe execution isolation and required security checks.
If current DEV routing supports only loopback, use an approved private
Tailscale/SSH access path; do not expose unfinished features publicly.

**Release cadence:** Owner says the visible DEV feature is satisfactory.
Reuse Task013/014 build, scan, SBOM, signing, pinned source/OCI, audit,
authorization, rollback and existing release controls. Run relevant release
checks once at the actual boundary, reuse unchanged evidence and promote
the same digest to PROD. A PROD config remaining `deployment_enabled=false`
is still a hard HOLD, not permission to improvise a release.

This rule supersedes older platform descriptions of mandatory three-stage
promotion but does **not** waive any security, authorization, backup or
required independent approval. See
`docs/adr/0012-direct-dev-prod-delivery.md` and
`docs/operations/dev-prod-direct-delivery.md`.

## Mandatory unambiguous chat status and next action (owner decision, 7 November 2026)

**Applies to every project ChatGPT workstream:** strategy, development, QA/review, teaching/content, publishing, operations and release. When the user asks whether a chat can continue, what it is waiting for, or requests a progress/closeout handover, **lead with exactly ONE status for the current chat**:

- **ACTIVE - [one specific, necessary action that this chat can execute now].** Use only when the action is actually unblocked and owned by this chat. Execute it in the current turn when possible, rather than merely offering more checks.
- **WAITING ON [named existing owner + exact required deliverable/decision].** Use when there is no remaining necessary task that this chat can independently complete now. State what evidence or event resumes this chat. Do not add hypothetical "I could still review/check/prepare..." suggestions to a WAITING answer.
- **DONE - [the exact scoped deliverable completed; next owner or none].** Use only when this chat's responsibilities are finished. Distinguish "source/QA complete" from a product actually live and accepted; a feature may still be WAITING overall.

**Never give contradictory statuses in one answer.** An optional check, vague preparation, repeated already-accepted test or invented improvement does not make a WAITING chat ACTIVE. If multiple chats have tasks, give their separate owners and dependencies *after* the one current-chat status. Verify the current canonical GitHub PR/Issue, exact source and real environment before determining status; correct an outdated status when new verified evidence appears.

**Keep progress answers concrete and short:** state (1) what is actually completed, including source-only versus live evidence when relevant; (2) the single remaining blocking condition and who owns it; (3) the next action **only if actionable now**, or the exact resumption trigger. Keep existing required security, academic, independent QA, approval and deployment gates. Do not turn this communication rule into new tests, approvals, PRs, meetings or a separate status framework.

**Example:** `STATUS: WAITING ON S03's production-published GTM-001 and a genuinely verified enrolled adult. M01 source and independent security review are complete. M01 resumes for the single real login-to-progression browser acceptance after S03's evidence and authorized activation.` Do not append "M01 could also examine installation preparations" unless an actual mandatory, outstanding check is documented.

**Cross-chat delivery limitation:** GitHub guidance and issue comments are durable instructions, not automatic messages to other already-open ChatGPT conversations. A receiving chat must read the current instructions on resumption. Preserve the existing project-specific final handover headings and actual named owners.

## Mandatory technical constraint: GitHub paid services are unavailable (7 November 2026)

**Reason: technical inability to use GitHub payment methods, NOT a cost-saving preference.** The Product Owner cannot use GitHub's payment methods because of an unresolved technical payment problem. Consequently **all GitHub services or features requiring a paid plan, billing enrollment, a registered payment method, purchased credits, or pay-as-you-go capacity are unavailable**. Do not plan, invoke, procure, depend on, or recommend them as an option. There is **no exception for separate owner approval**: the owner cannot resolve access by approving expenditure. Do not ask the owner to enable GitHub billing, try another payment method, increase limits, or switch to a paid GitHub plan as a fallback. This constraint remains active until the owner explicitly reports a real technical resolution and authorizes a change to this policy.

**Use our own execution path.** Keep using GitHub's source hosting, issues, pull requests and genuinely available free features that require **no billing enrollment or payment method**. A GitHub-hosted Actions job is permissible only if verified available to this specific account/repository **without any payment or billing setup**. Do not infer availability just because GitHub advertises free minutes or a free-tier allowance. If availability is uncertain or the job is blocked by billing, **do not dispatch or retry as a paid workflow**. Instead run the equivalent version-controlled first-party Python, Node, shell or other project scripts on existing authorized isolated local/DEV/QA systems, supported by appropriately vetted, version-pinned free open-source tools. Do not reinvent signature algorithms, cryptography or vulnerability intelligence. A self-hosted GitHub Actions runner is useful only if GitHub's workflow service itself works without requiring billing; otherwise execute scripts independently and attach source-bound evidence to GitHub.

**Preserve mandatory quality and release gates.** Tests, code and secret scanning, dependency/vulnerability evaluation, SBOM, provenance, real signature verification, zero Critical/High vulnerability policy where applicable, authentication and tenant/learner isolation, independent QA, exact-source binding, rollback/recovery and required approvals **must still pass**. Record exact source SHA, command, tools/versions, environment, output and reviewer. Do not forge a green GitHub check, silently disable protected checks, weaken security, use production secrets on an untrusted runner or claim a local synthetic test proves live acceptance. If a required GitHub check cannot work without payment, the associated merge or release stays **HOLD** until an independently validated equivalent is available and any branch-protection change is explicitly authorized. Do not bypass the control.

**Implementation discipline.** Protect untrusted PR execution using disposable isolated environments, least privilege, secret isolation and bounded resources. Do not copy learner/customer data into CI. Existing workflows are not magically converted by these instructions: owners must inventory blocked workflows and implement safe source-controlled alternatives in their existing delivery track, without creating a parallel CI framework or paid service. This document authorizes **no** workflow dispatch, billing change, paid GitHub feature, new infrastructure, production deployment, publication, database migration or security-gate removal.

## Product scope and delivery priority

Omnilyzer is an owner-confirmed, reusable technical foundation for
**independently operated SaaS products** (2026-10-17). It is not a
mandatory CMS, nor one shared business-application monolith. Keep product
business logic, UI, domain data and release schedules in their own
approved boundaries. A CMS is optional product functionality, not the
platform roadmap. Sharing PostgreSQL or authentication infrastructure
does not authorize cross-product data access.

Do not invent general-purpose SaaS frameworks, additional control planes,
customer billing, CMS editors, plug-in systems or other abstractions
without an evidenced product requirement. For a single operator,
prefer the least complex implementation that preserves real security,
tenant isolation, provenance, reproducibility, rollback and recovery.

Near-term work is prioritized: (1) isolate and resolve the existing Task
014 DEV promotion blocker; (2) independently verify one approved
end-to-end DEV deployment; (3) integrate one real SaaS product workflow.
The successful Task013 Analytics release 0.15.0 (and earlier canary releases)
is distribution acceptance, not production application acceptance. Never conflate successful CI,
a signed package or a synthetic test with live deployment readiness.

## Development orchestration

For Omnilyzer development, ChatGPT is the primary orchestrator. Treat the current
repository, this file, applicable ADRs/contracts, SECURITY.md, and
CONTRIBUTING.md as authoritative; inspect current state rather than relying on
conversation memory. Keep Omnilyzer isolated from unrelated organizations,
systems, customers, policies, prompts, documentation, tests, and code.

Use Remote Desktop Commander through the isolated omnigpt@omnilyzerdev account
for DEV-server inspection, edits, debugging, tests, browser validation, and
deployment.dev_handoff. Preserve its unprivileged boundary. Use the GitHub
connector directly for GitHub reads/writes, PRs, checks, reviews, merges, and
post-merge verification. Use Codex selectively for substantial implementation,
refactoring, or debugging where it adds value, not for mechanical workflow.

The user should normally provide requirements and decisions rather than relay
commands or output between systems. Require user action only for operations that
need their authority or cannot be performed through connected tools. Normal work
uses a dedicated branch, progressive validation, complete diff review, GitHub
security/CI checks, and a final deployment.dev_handoff leaving DEV clean and
synchronized to main.

## Lean feature delivery (owner decision 2026-10-29)

The owner is a solo operator. A normal product feature must not recreate the
large multi-chat, multi-PR, multi-week process experienced during the initial
Analytics integration. Optimize for a working user-visible capability on the
existing platform, with the existing security boundaries intact.

1. **One accountable delivery chat.** The owner describes the intended user
   outcome, not the technical task breakdown. The delivery chat owns discovery,
   implementation, integration, tests, release and final acceptance. Ask another
   specialist chat for one bounded independent check only if necessary. Coordinate
   directly through GitHub; do not require the owner to relay messages.
2. **One short feature contract.** Before coding, define the user journey,
   concrete acceptance criteria, explicit non-goals, affected product/repository,
   and what constitutes a real working deployment. Confirm a material scope
   trade-off once; do not demand approval at each implementation step.
3. **Reuse before build.** Inspect existing platform capabilities, product code,
   tests and infrastructure first. Prefer one cohesive feature PR per repository
   and one integration handoff; avoid framework-building, generic policy
   extensions, speculative security layers, duplicate evidence sets, micro-PRs,
   and unrequested features. Separate changes only for a genuine independent
   risk or required repository boundary.
4. **Demonstrate the product early.** Deliver the smallest secure end-to-end
   browser/API journey and actual persistence as soon as feasible. Evaluate
   success in terms of the feature working for its intended users, not PR count,
   test count, documentation count or release artifacts alone.
5. **Proportionate validation.** Run focused tests while changing code and the
   required integrated/security checks at the release boundary. Reuse previous
   unaffected proofs; rerun when the relevant input, code, dependency, or
   security boundary changes. Never skip mandatory security gates, tenant
   isolation, authorization, data protections or recovery checks.
6. **Task 013/014 are reusable automation, not new projects per feature.** For
   deployable product versions, use the existing approved build, scan, SBOM,
   provenance/sign, publish, verify, deploy, health and rollback workflows. Keep
   required policy gates automatic and fail-closed. A normal product change must
   not require new Task 013/014 implementation. Static-only changes may use
   their existing approved static publishing path where applicable. A material
   new runtime or trust boundary is an exception requiring explicit review.
   **Before any Task013 dispatch**, follow the canonical ChatGPT GO/HOLD
   checkfile at [docs/operations/task013-release-readiness.md](docs/operations/task013-release-readiness.md);
   do not guess from previous release success or skip its real-host checks.

7. **Batch work; ask the owner only for real decisions.** Progress through safe
   reads, edits, tests and review in one delivery stream. Pause for privileged
   operations, approval-required merges/deployments, changed scope, or an
   actual blocking conflict. Never treat a time target as permission to bypass
   required controls.
8. **One concise handover.** Record exactly what works, the deployed version
   and environment, real acceptance evidence, outstanding defects, rollback
   path, and the single next action. A feature is DONE only after the agreed
   real user journey works in the intended environment and required release
   checks pass; a draft PR or synthetic test alone is not DONE.

## Embedded QA and release readiness (owner decision 2026-10-30)

Quality assurance and test management are integral to each feature delivery, not
a late separate phase that first appears in Task 013/014. Apply **shift-left QA**
using existing repository checks, CI and release/deployment contracts; do not
create a separate QA organization, standing test chat, generic test framework or
approval bureaucracy for ordinary product changes.

1. **Accountability from day one.** The one accountable delivery chat owns
   functional quality, security tests, release readiness, real user acceptance
   and defect resolution. Request a narrow independent review only for a
   material risk or required existing policy; do not hand a half-tested feature
   to another chat at the end.
2. **Definition of Done starts in the brief.** Alongside the user journey,
   identify the few observable acceptance scenarios, negative/unauthorized and
   cross-tenant cases as relevant, data migration/persistence implications,
   operational prerequisites, and intended deployment/rollback path. Choose
   checks in proportion to actual change risk; avoid expansive test plans for
   simple changes.
3. **Release-contract preflight before substantial implementation.** Identify
   the current product's Task 013 build/runtime/dependency/security-policy
   expectations and Task 014 identity, configuration, secrets, readiness,
   deployment and rollback requirements. Check for missing contracts, vulnerable
   dependencies, unsupported runtime assumptions, unavailable environment
   prerequisites or incompatible ownership boundaries *early*, and fix the
   owning cause before building more features. Do not assume the synthetic
   canary proves the real product deploys.
4. **Test continuously and progressively.** Add or adjust focused automated
   tests with the changed functionality; exercise the actual browser/API/data
   path and necessary security boundaries at integration milestones. Prefer
   existing fixtures and test infrastructure. Run fast targeted tests during
   iteration, required broader checks once stable; do not rerun unchanged large
   suites or generate duplicate test evidence after every edit.
5. **Surface release blockers before the final release.** Use existing PR/CI
   checks for build reproducibility, locked dependencies, relevant SCA/image
   vulnerability exposure, configuration, schema compatibility, readiness and
   release-policy constraints as early as practical. Early scans are feedback,
   not a substitute for the mandatory final immutable-artifact scan, verified
   signature, provenance, authorization, and release gates.
6. **Keep one current defect/readiness picture.** Record only actionable open
   blockers in the canonical feature issue/PR, clearly distinguishing product
   defects, environment prerequisites, security policy failures and approvals.
   Resolve them in the owning delivery stream and record evidence once;
   escalate a genuinely blocked decision rather than starting endless
   cross-chat handoffs.
7. **Ship only proven outcomes.** At release, run the existing required Task
   013/014 controls and a small real-user smoke journey plus relevant failure
   and rollback checks. Verify the exact deployed artifact, environment,
   health, access control and data behavior. Automatic failure must stop
   promotion or safely roll back; never weaken policy to meet a schedule.
   Declare DONE only when the accepted user journey works on the intended
   live environment, not when CI or isolated tests alone are green.

## Cross-chat continuity and source of truth

ChatGPT conversation memory is useful context but is not a complete or reliable
repository state ledger. For each substantial new task, read this AGENTS.md,
the current relevant GitHub issue/PR and exact source HEAD before proceeding.
Keep one canonical feature issue/brief and one concise current-state handover,
with links to the actual code, rather than multiplying coordination threads.
Update the canonical issue at meaningful milestones and closure, not for every
small edit. The repository and current deployment evidence are authoritative
over remembered chat summaries. Do not claim an asynchronous personal-memory
update or infer that a file was deployed merely because it was committed.

## Before Task014 promotion

For Analytics release preparation or promotion, read
[the Task014 pre-release checklist](docs/operations/task014-pre-release-checklist.md)
before dispatch. Reconcile evidence against current source and installed state,
distinguish ordinary releases from platform setup, and keep unsupported releases
blocked. Reuse qualification for unchanged boundaries; include blob streaming
and coherent operation/credential/response deadlines when those boundaries change.

**Permanent Task014 failure-prevention rule (21 November 2026):** Before each
signed promotion, inspect the actual installed broker/executor, verify the
**specific producer -> signed CI request -> root-owned broker -> UID991 executor**
version/identity contract against the current signed active slot and journal,
and reuse accepted evidence only where identical. A CI preflight, unverified
OIDC claim decode, signed Task013 artifact, or HTTP 200 on the old application
is never proof that the *new* signed request will pass the live broker. Capture
one immutable run ID, UTC request window, authenticated response, and the
corresponding **time-filtered** allowlisted broker/UID991 phase markers; never
mix earlier journal events into the current incident. Differentiate 403
(rejected) from 503 (unavailable) and from a successful broker/executor receipt;
none alone identifies root cause. On failure, stop automatic retries, preserve
replay/JTI, signed OCI, route/retirement journal and recovery state; classify
the owning boundary and the original cause **before** any next unique signed
request. Never reset consumed replay, rerun Task013 or reapply prior repairs
without a proved matching defect. A required human-only root read must be ONE
bounded, read-only, secret-free command with exact host, responsible actor and
output. The delivery chat owns the end-to-end repair and does not use the owner
as a message courier. Detailed runnable checklist and historical evidence:
[Task014 pre-release checklist](docs/operations/task014-pre-release-checklist.md)
and canonical [Issue #281](https://github.com/MichaelTrueX/omnilyzer-platform/issues/281).

**Mandatory three-config Task014 workflow-SHA reconciliation:** The actual
running Analytics broker constructs its original GitHub OIDC verifier from
the original root-owned C32H
`/etc/omnilyzer/deployment/broker/dev.json`, **not** the independent
Analytics broker product config. Before every signed Task014 DEV dispatch,
independently verify the exact `expected_workflow_sha` in ALL THREE
protected files: original `broker/dev.json`, Analytics `broker/analytics.json`,
and Analytics `dev/analytics-executor.json`. Each must match the exact
protected GitHub main/workflow SHA and the SHA loaded by the running broker.
A source cutover or a pairwise Analytics-specific config check does NOT
establish that the original broker verifier was rebound. This is an explicit
**release-blocking three-config gate**, not merely a recommended inspection:
for each distinct future Task014 dispatch the accountable release chat must
capture one exact, root-attested, secret-free `PASS` matrix for the
same GitHub main SHA covering (1) original C32H broker `dev.json`,
(2) Analytics broker `analytics.json`, (3) Analytics executor
`analytics-executor.json`, and (4) the running broker generation
and restart/reload evidence. Each file must be validated under its original
root-owned metadata and canonical schema. A missing, inaccessible, stale or
unverified value is `HOLD` and **prohibits dispatch**, even with
successful Task013, green CI, correct product-specific configuration,
`/readyz` HTTP200, or owner GO. Recheck current protected GitHub
HEAD immediately before submitting the *one* permitted dispatch: a new
merge/commit invalidates the previously accepted gate. An owner approval for
a release candidate does not override this technical prerequisite.

**Prevent this at source-change time:** Before merging any PR into protected
main, including docs-only PRs, identify whether its resulting GitHub workflow
SHA will change. While a live broker is pinned to the old SHA, leave the PR
unmerged or perform the separately approved stopped/restarted authority
transition as a coordinated release operation **before any subsequent
dispatch**. Never force-merge, silently repin the broker, weaken signature
checks, or issue repeated deployment attempts to test an unknown pin.
After any scoped, independently reviewed and owner-approved rebind,
verify the original broker restarted with a new PID and the fixed canonical
SHA, preserve the signed Analytics image, route, replay and recovery custody,
and then record a fresh full four-part gate before considering a new signed
dispatch.
**Enforced pre-dispatch implementation, not just documentation:** The
current, immutable-630-bound source-only operator in draft
[PR #315](https://github.com/MichaelTrueX/omnilyzer-platform/pull/315)
provides a root-only, read-only `--release-preflight`. After independent
M04 acceptance and authorized installation, it verifies all three canonical
protected config files, broker process start after the original config
mtime, exact generation-4 source/permissions and signed active-image/route.
It exits nonzero on mismatch. The release owner must actually run and
verify this tool before the *separately approved* next signed Task014
request and must recheck protected GitHub main SHA immediately before
dispatch. **This fixed tool is not automatically invoked by GitHub CI**,
which cannot read DEV root-protected files. A later GitHub main/source
generation requires an independently reviewed replacement binding, not
reuse of a stale fixed-SHA PASS. Neither PR315 source nor this draft
instruction is a live install or authorization to run Task014.

The verified 21 November 2026 incident #44876028251 demonstrated why this
is mandatory: original C32H broker still pinned prior `c6d6b067...`,
while Analytics broker/executor and GitHub used `630db1ae...`, producing
`broker_oidc_identity rejected` despite unverified CI `oidc_codes=ok`.
Do not weaken verifier rules or repeat Task013/Task014 as a substitute.

**Mandatory signed-OIDC regression gate for EVERY Task014 release:** Compare the
exact installed `deployment/oidc_verifier.py`, `deployment/identity.py` and
`deployment/jwks.py` against the previous accepted runtime and the current
protected workflow authority. Reuse the existing real-RS256, synthetic-JWT
tests including a valid canonical GitHub JOSE `x5t` header for **all three
audiences** (deployment, Zot, Forgejo); retain malformed header/thumbprint,
signature tamper, kid/JWKS selection, issuer/audience, workflow/ref/environment,
time and replay negative tests. When a relevant boundary changes, additionally
run a source-bound broker positive test with a cryptographically verified token,
not merely decoded claims. **`task014_diag oidc_codes=ok` is never an OIDC
verifier PASS**, and a public JWKS fetch is never evidence that a specific
historical JWT was accepted. Record authenticated live-broker OIDC admission as
UNKNOWN unless actually observed; use the existing authorized non-promoting
probe where its *documented scope* fits, never claim its Zot-only success proves
broker deployment authority. Before any new signed dispatch after a 403, require
one exact-run UTC-scoped phase diagnosis, verified cause or explicit recorded
UNKNOWN, unchanged replay/route custody, focused independent security review
where changed, and a reasoned single owner authorization. No blind repeated
releases to improve logs. The historical October 2026 `x5t` incompatibility
was reproducibly fixed by [PR #202](https://github.com/MichaelTrueX/omnilyzer-platform/pull/202)
and the next real run changed from HTTP 403 to 503, **but the original JWT was
not retained and the October 403 cause was never conclusively proven**.
The 21 November 2026 HTTP 403 reached `broker_verify_oidc` despite the
installed `x5t` fix; its specific JWT rejection is still UNKNOWN. Never
relabel it as the old `x5t` defect without a matching verified reproduction.

## Before editing and context discipline

- Understand the affected execution flow. Search for the owning implementation
  and relevant callers before broad reading; use targeted reads once located.
- Prefer current repository code, tests, applicable ADRs/contracts, and repository
  instructions over conversational summaries.
- Load information when relevant, rather than speculatively. Avoid rereading
  unchanged full files when a focused read or git diff suffices.
- Do not read generated artifacts, dependency trees, caches, build output, or
  large lock/data files unless the task specifically requires them.
- Preserve complete source context whenever partial reading risks an incorrect
  change.

## Implementation

- Reuse existing Omnilyzer implementations and patterns before creating new ones.
  Fix the shared root cause rather than individual symptoms.
- Prefer Python standard-library or existing platform capabilities where
  appropriate; avoid new dependencies when an existing safe solution suffices.
- Avoid speculative abstractions or scaffolding. Make the smallest correct
  change preserving the architecture; do not minimize files or lines at the
  expense of proper separation of concerns.
- Keep permanent, broadly applicable rules here. Keep task-specific procedures
  out of this file; load them on demand. Do not relocate existing rules into
  skills without a separately scoped task.

## Security and authentication

Never simplify away authentication, authorization, tenant isolation,
trust-boundary validation, token/session protections, CSP/CORS protections,
error handling needed to prevent data loss, required observability, or
security-relevant tests.

Authentication/session architecture is currently a protected boundary. Existing
owner guidance and accepted repository architecture are not fully aligned on
browser token/session storage. Do not change authentication flows, token
transport/storage, session storage, cookie behavior, or frontend credential
persistence incidentally.

For any task touching these areas:
- inspect the current implementation and applicable accepted ADRs first;
- preserve current behavior unless the task explicitly authorizes an
  authentication architecture change;
- if the requested change conflicts with an accepted ADR or current security
  contract, stop and report the conflict rather than choosing one silently.

Resolving the browser authentication/session-storage architecture requires a
separately scoped security architecture task and, where appropriate, an ADR
update before implementation.

## Validation and failures

Use progressive validation where practical:

1. Directly affected focused test/check.
2. Relevant module/domain tests.
3. Relevant integration tests.
4. Full validation once implementation stabilizes.

Complete task-required and applicable repository checks. Do not repeatedly run
the entire suite after every small edit unless necessary.

Preserve complete failure/error information; do not suppress or summarize away
details needed for diagnosis. Treat security, authentication, database, and
migration failures conservatively.

For privileged live-state qualification whose public boundary intentionally
collapses internal errors, run a reviewed read-only component-level preflight
against the live host before asking for or performing the fail-closed gate. The
preflight must continue across independent assertion failures and surface the
complete mismatch set in one run. Do not promote newly observed live values into
authority until that full matrix has been inspected; fix cross-phase helper or
allowlist coupling at its owning layer instead of widening an earlier-phase
contract.

## Completion report

Work thoroughly and report concisely. Unless the task requests another format,
use:

- **Changed:** concise summary.
- **Validation:** commands/checks and results.
- **Remaining:** unresolved risks/issues, or "none".

Avoid long implementation narratives unless specifically requested.
