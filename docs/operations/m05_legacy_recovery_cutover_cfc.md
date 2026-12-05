# M05 Task14B P0: DEV-only recovery-aware immutable source cutover

## Current: actual9016 recovery PASS; Task01447511956842 spent before pull

Michael's exact “Go godkendt” for runtime9016, stage499123, recovery544373 and
inputf581d4 was executed. Fresh root read-only incidentmatrix6/6 PASS. Both
previous installed operators737cf2/7c6646 were preserved exclusively root0600
in the existing baa5 custody, with OWNER_GO_9016_20261205.json. Approved new
operators were installed root0500. Actual --check, ONE immutable76-file --stage,
--preflight-candidate-root-fix and ONE --recover-candidate-root-fix all PASS.

PID1 now selects immutable9016 for broker/executor. Four target config hashes,
closed source tree, exact live signedgreen and private routes PASS. Broker and
loopback active/running, socket active/listening, idleexecutor inactive/dead,
all Resultsuccess after recovery. Real owner signature passed as UID991 and
UID990 inside the actual new broker mountnamespace. 3141 readyz/livez200.
Replay b1240dca was unchanged by recovery; live slot_empty intent was archived
without resetting its spent run/JTI.

New root0700 custody `.m05-candidate-root-fix-47508092399` holds four root0600
beforeimages, pending-before, original UID9910600 pending archive SHA
`0cdc280d49bef15766a46aa0dc4d33d1a7ef1822fa3a45e1cf90195f376ae578`, manifest
`3755f2cc8c641bc2f591e1005d527f85199914b080c90b77ff230b979238c13c` and receipt
RECOVERED_NOT_TASK014_ACCEPTANCE SHA
`f6705ab31d94c4aa455a44ee13ca0ba7e5a806b08c485a06fb56cf63e01c0520`.
Three older custodies and all prior operator/owner receipts remain preserved.

ONE approved fresh Task01447511956842/attempt1, protected main0a11 and exact
inputf581d4, passed gate and reached real UID991 signed private preflight.
It returned503 at signed `zot_manifest_read` / UID991 `private_preflight`,
BEFORE replay execution, retirement, pull or container/route mutation.
Its replay row is consumed, request SHA
`07521f6103611aab2272065ab059a500e76556297782243fdf41e75cca3d9ae1`;
current replay raw SHA
`692f6f7c4097c2c9e29b10ee7330d70644829586e19ec05bd1ba684aba68bf31`.
The exclusive local dispatch marker is completed_failure_do_not_retry.

Read-only registry-side Nginx/Zot metadata show successful exact a0ce and c155
manifest GETs and signature reads earlier in this same run. The final failing
manifest request is absent from both service logs. Precise client failure
category is unavailable behind the intentional redacted boundary; a transient
connection/TLS failure is a hypothesis, NOT a verified root cause. Eight later
actual UID991 unauthenticated TLS/manifest checks all returned expected401 in
0.75–0.79s. Both on-disk exact manifest hashes and all13 blobs' stored sizes
match, c155 total329460350 bytes. No registry/PROD source, service or traffic
was changed. No credentials, payloads or customer logs were published.

Current DEV: signed0.16 green readyz/livez200; broker/socket/loopback healthy,
executor failed/exit-code after the request; no pending, unchanged original
gen2 transaction284ef19a, emptyblue, c155 NOT pulled. Canary containers remain
healthy;3020 returns the previously documented maintenance503, not a new
failure or a release GO. The existing unprivileged successor matrix observes
all five successor/monitor services active and Analytics200; protected metadata
remains correctly inaccessible there and was separately checked by root.

This is real controller/source recovery, NOT signed0.16.1 deployment or browser
acceptance. No root reset/restart, spent-run retry or PROD is authorized by the
consumed one-run GO. A separate fresh DEV request requires its own exact owner
approval; unchanged runtime/operators/Task013 evidence can be reused. Codex's
technical review remains developer evidence under the approved bounded policy
alternative, not independent review. Issue281 is canonical.

## History: candidate-root defect after spent Task01447508092399

The exact owner-approved270e stage and four-file switch completed with real
UID991/UID990 owner signature, selected source/controller and unchanged replay
checks. One approved Task01447508092399/attempt1 passed original OIDC/signature,
owner, sealed-FD and replay gates and reached UID991 candidate_stage. It lawfully
removed the old stopped0.15 blue under durable retirement, then returned503
BEFORE pull. Signed0.16 green remains running/readyz200; original gen2 route
is unchanged. Broker/socket active, executor failed, loopback fails closed on
pending intent. This is NOT0.16.1 acceptance. The run/JTI is spent; no retry.

Native read-only cause: candidate staging hardcoded the generation2/3
`analytics-app-candidate` Compose root while generation4 loader correctly
verified SHA-root270e. Compose/source hashes, mapped secret metadata/group,
active signed green, empty blue, private network name/ID/internal, exact
Composeconfigquiet and Composeps-empty ALL independently passed. Source fix
uses the SAME protected loader's SHA-root/ordinary flag; old2/3 paths remain.
The fixture now has a distinct legacy path and a real SHA-named temp tree.
Missing/conflicting flags and legacy/foreign paths fail before Docker. Fixed
candidate-phase diagnostics contain no payload, credentials or paths.

### Historical pre-install package specification

- PR316 runtime `90165c211c218588b3ca34e69ab4a8b26c4858c9`; only first-install
  changes from270e, hash `15e5b9b3d288f051482dc81849f8781dbfe9a6452924b434954e84efad534ae3`.
  Executor71325648/journalede2d069 and shared replay/controller/policy unchanged.
- Stage operator `499123c218b4478ef38f613f9a0219f309478ab04d4039f15718c5052921e8bd`,
  manifest `bf4bb08305c54e48cb57a89ea70078114f2e37ac75c6e3017833c11e2f2de40f`.
- Recovery operator `54437399e1932b1e5ffd91bc301128b10d7ba3133601ce7fe11384fc3ce55e0d`.
  New explicit --preflight-candidate-root-fix / --recover-candidate-root-fix
  binds only the observed incident. It reuses the existing durable retirement
  engine with fixed new incident values, restoring temporary module bindings
  even on preflight/error. Historical modes retain their original default pins.
- Exact new slot_empty pending SHA
  `0cdc280d49bef15766a46aa0dc4d33d1a7ef1822fa3a45e1cf90195f376ae578`,
  request `38978f3dd0fe7a0951e08c75da39b78e5b8be9e0e418f9f7c88b0ac6009c3257`,
  replay `b1240dcaa98ab9888b1aec094d19a08eb59dfd4b0c66a7fe960f2dc53955f688`.
  Current270e config/drop-ins and three prior custodies must match. Blue must
  actually be absent and exact signed green/private rules remain unchanged.
- New one-use root0700 custody `.m05-candidate-root-fix-47508092399`.
  Root0600 original pending/four beforeimages/manifest are fsynced before stops;
  the original UID991 pending is exclusively archived, four configs select new
  immutable9016, REAL UID991 baseline admission precedes starts, then live
  route/source/controller/replay checks. No image/SQL/replay/route mutation or
  old-request retry. Failure records exact trusted phase, restores original
  slot_empty and270e bytes and leaves controllers quiesced. No blind retry.
- Before eventual approved install, preserve current stage737cf2 and
  recovery7c6646 exclusively root0600; preserve all three prior root custodies,
  old request files/markers and OWNER_GO receipts. New9016 generation/operators
  are NOT installed on the host, and new custody remains absent.

### Actual qualification

Eight affected runtime modules: local Python3.14 and actual unprivileged DEV
Python3.12.3 **381 tests,380PASS/1platformskip**. The first local full suite had
an existing multiprocess replay race assertion (4 instead of5 replay losers);
that unchanged test passed separately, and full suites subsequently passed.
No assertion, timeout or shared replay source was weakened.

Affected dependent stage/recovery/baseline/preflight/bootstrap stack on actual
unprivileged DEV: **100/100PASS**. Local stack100:86PASS/14DEV-fixtureskips.
Local repository-quality945 files PASS. Runtime and operator hashes bind the
existing three PR branches; no main merge or paid check bypass.

Native root read-only stage assembly76/76/import61 PASS; incident component
matrix6/6 PASS, including exact new spent records and remaining private route.
Private copy-on-write namespace: actual root76-file stage, exclusive pending
archive, real four-file switch, REAL new UID991 admission and generation4
Compose-root equality PASS. Injected socket-start failure records phase/return1
and restores the actual original pending/four files, quiescing controllers
PASS. PID1/managerselection are simulated, explicitly NOT actual recovery.
No host mutation, replay change, dispatch, signing or PROD in qualification.

Proposed next request inputSHA256
`f581d42830c4534e4bc062f085828eec9cfe0b12930c8c4ebd46f28b6fe27b40`
changes only installed_commit from spentinputfda0b8 to9016. Existing CI producer
validation PASS. Same original Task01344025756074 and signed OCIc155f108; no
rebuild/resign. No new dispatchmarker. A NEW exact owner GO must cover these
changed root bytes, the same bounded author-review policy alternative and ONE
fresh Task014 after actual recovery/entrychecks. No PROD.

Codex authored the correction and operator: developer evidence, not independent
approval. Skipped external review grants none. Issue281 is canonical. The
previous270e GO was fully executed and does not silently authorize this new
incident recovery or another Task014. Earlier evidence follows as history.


## History: recovered cd3f baseline; reviewed completion correction (5 December)

The owner-approved **be6a0d8** separate resume was actually executed ONCE and
passed. Broker active/running, Analytics socket active/listening, loopback
active/running, executor idle/dead, all Resultsuccess; sourcecd3f selected.
Signed0.16.0 green/a0ce remained readyz/livez200, blue stayed stopped, replay
remained0dd19465. Original failed abea attempt and separate successful resume
custodies, including archived original pending, remain immutable. This is
controller/baseline recovery, not Task014 or signed0.16.1 acceptance.

The included external exact-cd3f review at09:36UTC identified three further
completion/publication problems and three test weaknesses. PR316 runtime
`270eddbdf09309d7c62d903fc054c75e7be75a67` addresses all six. Its executor and
journal are the only runtime bytes changed from installedcd3f; the historical
migration operator also changes source-only and MUST NOT remint its certificate.
PR317 stage operator SHA256 `737cf22fff9d895f5474b0b87f051124dfdcd5ab33ccf4184def6588ab05e256`
uses manifest `92026eaeb1b179645068bb4b52ce57f0a4849353672894529073c7d812b852ab`.

### Exact proposed switch, not yet authorized or installed

Current PR318 operator SHA256 `7c66468387c12ffb763beb8a5043dd3e0c0ff5d51bfc95ea78f73e7525ecb014` preserves historical modes and
adds ONLY `--preflight-review-fix` / `--switch-review-fix`. It requires:

- Both exact historical recovery custodies (failed and successful), their
  original hashes, unchanged protected legacy certificate/receipt and replay.
- Actual healthy recoveredcd3f controllers, idle executor, same signed green,
  stopped blue and private routes; no pending retirement in the live directory.
- Current four exact cd3f config/drop-in preimages. Only installed source SHA,
  the two corrected module hashes and the two WorkingDirectory paths change.
  No workflow, owner trust, shared broker, registry, DB, routing or unit settings.
- Closed root76-file currentcd3f/baa5 and new270e source validation; original
  root importer remains pinned with its61-file import closure. New user0400
  handoffs are `.delivery/m05-pr316-source-stage-270e-20261205` and
  `.delivery/m05-pr316-recovery-cutover-270e-20261205`.
- New exclusive root0700 custody `.m05-completion-fix-270e-20261205`, fsynced
  root0600 beforeimages/manifest before stopping broker/socket/idle executor.
  Loopback and app containers remain running. Four atomic file replacements,
  daemon reload, REAL UID991 new-source legacy admission, socket/broker start,
  exact manager source/controller/live/replay recheck, then success receipt.
- On failure, bounded phase/category/returncode is saved before restoring all
  four cd3f preimages, old UID991 admission and healthy old controllers. A failed
  restore is explicitly unverified and quiesces controllers while preserving
  loopback. No automatic retry, replay reset, Docker/SQL/route operation.

Before installing either replacement operator, preserve installed stage259c
and recoverybe6a exclusively as root0600 and record the exact new owner GO.
Neither the consumed be6a resume nor old Task014 approvals authorize these
changed bytes implicitly. No existing source generation is patched in place.

### Qualification and entry to Task014

- Runtime: eight affected modules, **378 tests:377 PASS/1 platformskip**, local
  Python3.14 and actual unprivileged DEV Python3.12.3. Use `umask 000` for the
  existing setgid fixture; no production permission assertions are weakened.
- Native root read-only source assembly **76/76, imports61** PASS; proposed
  cutover component matrix **5/5 PASS**, including actual current UID991
  admission and both existing recovery custodies. New target/custody absent.
- Private mountnamespace copy-on-write qualification: real root source staging
  and76-file validation, real four-file switch and UID991 new-source admission
  PASS. Injected error AFTER real new UID991 admission restores actual old
  files and REAL old UID991 admission PASS. PID1 controls/manager selection
  are explicitly simulated; no host file/controller/replay mutation or dispatch.
- Affected stack on actual unprivileged DEV: **94/94 PASS**, including stage,
  cutover, baseline recovery, split-source preflight and bootstrap modules.
  The first run exposed a stale historical PRE-install fixture: it assumed
  installed baa5/operator paths absent even after completed staging. Only the
  unit fixture now simulates those two absences; an explicit existing-path
  negative proves the unchanged production gate still rejects either path.
- Local repository-quality **945 files PASS**; all three pushed exact heads
  receive available free repository-quality checks. A skipped external review
  supplies no approval.
- Codex authored these corrections and supplies developer evidence, not
  independent approval. No purchased/paid review is requested. Preserve any
  qualified independent exact-head verdict and the owner's formally bounded
  policy alternative; request new precise installation/one-run GO only after
  this concrete package and evidence are available.

Proposed Task014 input SHA256 `fda0b8c456b2717f17709030330f0f671ee947a93d3721fda077eea6c2db77ff`
changes ONLY `analytics_installed_commit` from prior approvedinput5f5f56a to
runtime270e. Existing producer validation with authenticated metadata resolution
PASS. It retains product50540916, workflow0a11, original Task01344025756074 and
identical signed OCIc155f108. Old request files/approvals remain preserved and
unused; no once-only dispatch marker has been created. A single NEW precise
GO must bind this changed input before dispatch, after actual root switch and
all entry checks. No PROD action is included.

Everything below is historical evidence of earlier exact packages/decisions.


Status: approved runtime cd3f is actually staged, but its one authorized
root recovery returned HOLD and verified quiesced rollback. Original pending,
replay and four configuration preimages are restored. Signed0.16.0 still
serves3141; controllers are stopped, no0.16.1 installation/acceptance or new
Task014 request. PROD is untouched. The next source-only recovery below is
not installed or authorized by this document.

## Actual recovery HOLD and exact quiesced continuation — 5 December 2026

Michael explicitly approved runtime cd3f, stage259c6e0, recoveryabea095 and
one subsequent fresh Task014/input5f5f56a, including the bounded formal
policy alternative for author review. Both old libexec operators were
preserved as exclusive root0600 beforeimages in the existing baa5 cutover
custody. Exact new operators were installed root0500. Actual --check and
one --stage PASS: immutable cd3f76-file root now exists. Actual
--preflight-docker29 PASS, then ONE --recover-docker29 returned generic HOLD.
It was not rerun. Task014 was not submitted; its conditional approval/input
is unused and unchanged.

Actual root-only first recovery custody contains exactly seven root0600
files: four configuration beforeimages, pending-before.json, manifest.json
SHA2560783352660f8a0b67e770b123be23b7de44fb38c534aa1bc32215fbd7d236051,
and ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING
SHA256eba00912c2eb51adaac87c3ef8c8c9a2ffdde9a983d6f25ad648368062dc1601.
All four original hashes and the original UID991 pending6802dbd5 are
verified restored. Replay0dd19465 is unchanged. Broker/socket/executor and
loopback are inactive/dead, old baa5 still selected; nginx remains active.
Private3141 readyz/livez200; exact signedgreen/stoppedblue/Canary unchanged.
This is verified stopped rollback, not recovered Task014 functionality.

The generic error discarded the original failing phase/category. Bounded
PID1 journal proves first daemon-reload then rollback daemon-reload, with no
controller start in between. Original failure is not proven. Root read-only
components all pass after rollback. An isolated private mount namespace
with disposable copy-on-write views also passes the exact four-file changes,
pending archive and REAL UID991 selected admission; systemd controls and
manager source selection were explicitly simulated. The namespace leaves
host configuration/custody/replay unchanged. It is developer qualification,
not live recovery or release authority.

The next operator SHA256 is
`be6a0d8f0d70a9b7ca0854bec19b6751ee52343a821a9f595bc33a4effd472af`.
It adds bounded durable FAILURE.json (trusted phase, exception category,
returncode only) before rollback; logging failure never prevents rollback.
It queries fixed loaded units and resets only a known actual failed state;
inactive/dead units require no reset. This removes an unnecessary native
control call; it is not a claim that reset-failed caused the original HOLD.

Explicit --preflight-docker29-resume / --resume-docker29 first require the
exact seven original rollback files/hashes and exact four quiesced units,
unchanged currentbaa5/targetcd3f source, four-file delta, signedroute and
spent replay. They use a DIFFERENT one-use root custody:
.m05-docker29-retirement-47496526299-resume-cd3f-20261205.
Original custody is never removed, renamed, edited or retried. Existing
resume custody blocks another attempt. Actual controller actions remain
behind a new precise owner/source decision for this changed operator.
Runtime cd3f, installed stage, product configs and Task014input5f5f56a are
unchanged; the already given conditional dispatch approval is retained.
No additional source-stage, cert issuance, replay reset or PROD is proposed.

Actual qualification of this NEW source (not installed): local123 tests,
116 PASS/7 DEV-fixture skips; DEV as actual omnigpt123/123 PASS. Root
read-only component matrix6/6 PASS includes original seven-file rollback
custody/quiesced units, unchanged four-file delta, current/target76 closures,
protected replay/pending, signedroute/stoppedblue and an empty native reset
plan. Separate private copy-on-write namespace tests exercise REAL root
file operations and UID991 admission: successful continuation PASS; injected
systemctl-start failure gives exact durable phase/returncode and restores
old files/pending with controllers quiesced PASS. PID1 controls and manager
selection in those tests are simulated. The original custody is unchanged.
These tests do not establish original failure cause or live acceptance.

The earlier plan/evidence below is history where superseded by this actual
outcome. Never reuse its original --recover-docker29 or stage mode.

## M04 completion corrections, Docker29 failure and bounded recovery — 5 December 2026

Actual cause: Docker29.8.1 prints a deprecated --time flag warning to **stdout**
before the full CID. Dormant stop succeeds; strict acknowledgement fails before
removal. An own empty, networkless, no-port/no-host-volume rootless fixture
reproduced bad old acknowledgement and exact --timeout acknowledgement, then
was removed. No actual workload was touched by that qualification.

PR316 runtime `cd3f1904baac54ba7d58fdb06223ce5fd4465ad2` retains both exact-ID
stop calls to --timeout. It does not strip stdout, accept warnings as identity,
weaken signatures or change auth. Its tests model the actual producer warning
and still reject extra stdout. Prior Docker29 evidence: locally140PASS/1skip; DEV85/85 directly affected
candidate/active-state/first-install/stage tests PASS. An attempted broader DEV
run hit known setgid EPERM in23 temporary replay fixtures; those strict
fixtures pass locally and were not relaxed. SSH and Desktop Commander have
separate /tmp namespaces, so the SSH alternative could not access that test
checkout. These are reported environment limits, not live deployment proofs.

The later M04 review #7434980750 identified two P1 and one P2 finding in
that source. Runtime cd3f additionally makes interrupted completion converge
through verified metadata-only reconciliation before admission, qualifies
legacy replay custody/schema through the existing descriptor-bound guard,
and corrects the ordinary generation2 fixture with a real finalizer test.
Shared Canary/replay code and schema are unchanged. The Docker29 correction
is retained. Current source validation is recorded in Issue281; these tests
are developer evidence, not independent approval. Current verified results:

- michael-laptop/Python3.14: eight affected source/storage/candidate modules,
  360 tests:359 PASS, one existing platform-dependent skip.
- DEV/Python3.12.3 as real unprivileged omnigpt via the existing SSH access:
  the same modules plus source-stage qualification,368 tests:367 PASS,
  one existing platform-dependent skip. Desktop Commander first hit EPERM
  setting test-only setgid directories. SSH preserved the actual test modes;
  correcting HOME to /home/omnigpt resolved its initial Compose-plugin lookup
  failure. No product/source permissions or assertions were weakened.
- DEV at recovery source78b7001:119/119 recovery, boot, stage and supervisor
  tests PASS. The retained unsupported-rename regression in the merged
  ordinary finalizer test file also PASS on DEV. Privileged transactions in
  unit tests remain simulated.
- Actual root read-only target assembly76/76 and importer graph61 PASS.
  Recovery component matrix5/5 PASS: four-file authority delta; target/current
  76-file closures; protected records/replay; failed service boundary; exact
  signed green, stopped historical blue and private rules2/3. The unchanged
  shared replay helper independently validates actual descriptor custody,
  integrity and exact schema; SQLite hash is unchanged. Neither root CLI
  install/stage/recovery nor a new dispatch occurred.

Michael's latest approval
covers prior runtime68b8/recovery4de0 and one fresh request conditionally on
the existing gates. It does not close the new M04 HOLD or authorize these
changed privileged bytes. Nothing new has been installed or dispatched.

Current protected evidence: original journal SHA284ef19a remains generation2
switched; retirement SHA256
`6802dbd556b89397665936e36f8671635779cda29724e9c8003c9ac7fd7749c8`
is retirement_pending for request
`a94d95e133dbe394a60b586a22ccfebe746fad83ed10f24b4c2c5b27bb10bfb7`.
Run47496526299 is executing/spent; no retry. Blue0.15 is stopped/exited0 and
still present, green0.16 healthy and routed, PG/volume unchanged. Pending
correctly keeps executor failed and loopback auto-restarting/HOLD. App HTTP200
alone does not establish recovery. Replay after this failure SHA256
`0dd19465f271c911d6ad0b011a18be04f90dd3872d869682b9c178dadc80d293`;
old44890393889 is now absent after normal consume retention, never reset.

The existing PR317 stage now binds cd3f, same76-file330f baseline and exactly
THREE replacements. Manifest `2842b4716a49a0f674973535880553e08691a4ed3b91162540f305a7dbfaec22`;
operator `259c6e0a13d894f0b3bb88855f39fc25e19501aa2e76514f51ea57a5868aa5bb`.
Actual native root read-only76-source qualification PASS; no stage install.

The existing cutover operator additionally offers explicit
`--preflight-docker29` / `--recover-docker29`, SHA256
`abea095fb4235185ef9c3c2c43ddfb35ad85dd0936e90f7d6368f692303a4440`.
All old one-use modes stay historical and cannot be reused. This new mode:

1. Requires exact DEV/root/operator metadata, new staged76-file closure,
   pinned old baa5/newcd3f four-file delta, unchanged workflow0a11, original
   root certificate/final receipt, exact failed replay row/hash and pending
   intent, stopped blue, healthy green and Canary/private rules2/3.
   The current baa5 closure is independently pinned, never inferred from
   cd3f's replacement hashes. Product source deltas are exactly executor,
   route journal and first-install; no other authority field may change.
2. Durably stores all four config preimages and pending/manifest in new
   root0700 `.m05-docker29-retirement-47496526299` custody before stops.
   It stops broker/socket/executor/loopback and repeats artifacts/live checks.
3. Archives the original UID991 retirement file into that root-only custody
   under the original route-directory flock using Linux RENAME_NOREPLACE;
   no overwrite/delete of evidence. It performs **no Docker operation**, no DB
   or replay write. The original stopped blue is retained.
4. Atomically selects cd3f in the two product configs and two source drop-ins.
   Targets: both configs `f816a1f70687e03ac83ff787814681ede4a642f262cf7ef89a8cfad35d6899a5`,
   broker-dropin `aea2793f2d07460fabb1177de61ee97b88f14d54d27a6d141c8c80fded84ca47`,
   executor-dropin `f6674ecf0556312f7995467ab8126a92c6b39211bdcc5dcd7b7f9cb667ee24a8`.
   It checks the real UID991 source loader/legacy admission before recovering
   only the known failed units, then starts loopback/socket/broker and checks
   actual source selection and unchanged signed route/replay.
5. On failure, it restores all four old files and original pending intent,
   including rename-success/fsync-failure. Controllers stay **quiesced** on
   old source with original pending; this is explicitly not healthy service
   rollback. Incomplete restoration records ROLLBACK_UNVERIFIED_HOLD. No
   automatic rerun or spent-request revival is permitted.

Deployment of these NEW exact operator/runtime bytes and archive recovery
requires a new precise owner/policy decision. Before replacing either existing
root0500 libexec operator, preserve and hash its old bytes (stage64f5b53b and
cutover3f28c9af) in existing root-only cutover custody. After authorization:
install exact stage bytes, --check/--stage, install exact recovery bytes,
--preflight-docker29, then one --recover-docker29, and verify the actual state.
No in-place edit of installed application source, controller or policy.

A separately approved subsequent Task014 must use a distinct run/JTI and the
new installed cd3f input. The prepared JSON differs only in that installed
source field; SHA256 `5f5f56a4231be4c5d070d826f416a0fac806cc010f6122429893e2dc4afed92e`. Same signed
Task01344025756074/c155 OCI, owner signature, product50540916 and main0a11.
It is review-only and has not been submitted. PROD remains behind separate
explicit approval after real DEV acceptance.

## Earlier cutover and first ingress failure — historical evidence

Michael explicitly approved the exact075f157 five-file plan, workflow630db1
->0a11 and the same bounded policy-level alternative for author review.
Operator SHA256
`3f28c9afbe300dd2a37dc8a312e25cbd1ddd65bde563f2a4aa7e249f2c66edae`
was fetched from GitHub075f157, installed root:root0500, and passed a fresh
four-component read-only matrix and native `--preflight-boot`. One
`--switch-boot` returned `M05_CFC_LEGACY_RECOVERY_CUTOVER_PASS`.

Independent postchecks: broker active/running UID990, Analytics socket
active/listening, executor inactive/success between requests, both units
select immutablebaa5, and the three configs exactly select0a11. Original
Canary socket and loopback remain active; private3141 readyz/livez/root200.
Root0700 `.m05-ordinary-cutover-baa5...` custody has five root0600 preimages,
manifest SHA256 `a197eaa87847abe50e169848be84889932379df03a732869442f957491bf15a5`
and SOURCE_SWITCH_COMPLETE
`1e00e05b243ee0bbf4d27b13317a2528cd480019c43d854b7648042968fc6399`.
Journal and replay retain their original hashes. No rollback was needed;
these receipts do not claim a live five-file rollback drill.

The real0.16.1 public owner proof was recovered from original consumed-run
logs, not re-signed. Its SHA-bound approval `a670caea9f6c4383301ab2eeada1c14405723f82de3354d7824f466d50676580`
verifies against the installed root anchor as UID991 and UID990 **inside the
actual broker mount namespace**. Host UID990 correctly cannot read the private
DEV trust path; do not change permissions to make that host-only probe pass.
The actual source/config loaders pass for both principals. UID991's read-only
root-attested legacy restart admission passes without journal/replay mutation.
These are host/namespace component proofs, not a successful sealed-FD request.

DEV at exact075f157:60/60 focused tests PASS; local Python3.14:53PASS/7
DEV-only fixture skips. Root metadata preflight is complete with no
missing/inaccessible/invalid required file; successor_runtime_observed=true.
Unauthenticated broker GET returns403 without executor start.

Michael separately approved one fresh Task014 using inputs SHA256
`226b2c2b8d72cc102bf187fcf48167dfed7946c4c977accfd429500b1afe8cd1`.
Only new run47495497410/attempt1 was submitted, on main0a11. Its gate and
OIDC acquisition passed; submission returned HTTP502 before reaching broker.
There is no replay row for this run and no executor invocation; historical
44890393889 stays consumed. The submission marker prevents automatic retry.

Full read-only ingress diagnosis: Tailscale443 still targets existing
127.0.0.1:3032, but nginx.service is inactive/dead/success and disabled, with
no start since boot. Only approved3032 loopback is in the loaded Nginx
configuration. `nginx -T` passes; its sole origin config SHA256
`3508d56ac408c966df0cea24ec8f33e85524af429c7f7009efa5d0246dc26518`
matches the unchanged GitHub source. Direct broker3031 GET403, private
HTTPS502 and no3032 listener independently establish this origin outage.
Starting that service and any subsequent distinct dispatch require their
precise owner authority; no enable, config, public route or PROD change is
implied. Rollback for the proposed unchanged-config start is stopping that
same service. Never retry47495497410 or reset replay.

## Earlier baseline recovery, staging and exact cutover plan — 5 December 2026

The Product Owner accepted a bounded policy-level alternative for the exact
c401 baseline sources and previously approved maintenance scope. The technical
reviewer is the authoring Codex M05 agent, not an independent reviewer. Root
operator `d2564ced…` was installed by exact GitHub hash and run once. It returned
`M05_SIGNED_0160_BASELINE_RECOVERED_NOT_TASK014_ACCEPTANCE`. Private 3141
`/readyz`, `/livez` and `/` returned HTTP200. The original signed0.16.0 green
CID/image now uses static `172.20.0.4`, original blue `.3`, PostgreSQL `.2`;
all CIDs, images, aliases, secrets and original database volume were preserved.
RootlessKit retains Canary id2 and has exact private green3141 id3, no3142.
The supervisor is active/running with installed SHA256
`5beeb389202fdca0ecefb445ae3bbec0af1f951c077651666ff24bad87ee5495`.
Root0700 custody `.m05-dev-boot-baseline-20261205` contains root0600
`BASELINE_RECOVERED.json` SHA256
`d380d0b2d79cb648908b961b21a04271f05835841a53f27e00dd93e5a66c71ac`.

The exact PR317 source-stage operator `64f5b53b…` is now correctly owned by
PR317 commit `1441aaaa167a8882b489c6b2b43804ff0a3c3c69`; moving its previously
reviewed bytes back from PR318 leaves the full stack tree unchanged. Its real
root `--check` and `--stage` passed. The immutable root-owned baa5 source tree
contains exactly76 files with manifest SHA256
`5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a`.
Only the executor and route-journal runtime modules differ from baseline330f.
The exact baa5 legacy migration `df880822…` passed real root preflight and ran
once. Its new root:9910440 completion certificate has SHA256
`32f36a688022d1ceafb2a101682c73c28bcc1470e9c087c92b18336079a1def6`.
Original final/OAT receipts, journal and replay remain unchanged. At staging, services
still selected330f: broker/executor inactive/success; socket inactive/disabled.
Staged source and certificate do not establish actual Task014 acceptance.

The historical four-file cutover below requires a failed executor/socket and
active broker, so it correctly rejects this root-receipted boot state. The
same operator now has explicit `--preflight-boot` / `--switch-boot` modes;
there is no generic inactive-unit fallback. Admission requires the exact
root recovery receipt, installed supervisor, all16 reviewed unit properties,
all76 source hashes, original OAT and root certificate, unchanged consumed
run44890393889 and the actual UID991 signed0.16.0 route. Boot mode never calls
reset-failed. It preserves the healthy loopback while selecting baa5 source
and starting the existing socket/broker. Any failure restores every selected
preimage and original330f selection. It keeps broker/socket inactive and
rechecks the complete root boot boundary before recording
`ROLLBACK_TO_330F_BOOT_BASELINE`; uncertain restoration records
`ROLLBACK_UNVERIFIED_HOLD` and retains custody.

A separate real authority mismatch was found: GitHub main is now
`0a11c9475c94a819cd6b9464dc9b25075fb9d68d`, but all three installed broker and
product configs require workflow630db1. GitHub compare630db1...0a11 shows one
commit changing **only AGENTS.md**; workflow, deployment and release bytes
are identical. A new dispatch from main would otherwise fail OIDC admission.
The explicit boot plan proposes one atomic five-file transition: the same
two product configs and two WorkingDirectory drop-ins plus shared broker
`dev.json`. It rotates only `expected_workflow_sha` from630db1 to exact0a11
in the shared config and preserves every other field, UID/GID and trust pin.
The product configs additionally select the reviewed baa5 runtime and its
two changed hashes. Canary deployment/configuration and traffic are untouched.

Prepared, user-owned0400 review payloads are separate from the historical
payloads: `.delivery/m05-pr316-recovery-cutover-boot-baa5-20261205/payload`.
The five exact destinations and target SHA256s are:

| Destination | SHA256 |
| --- | --- |
| `/etc/omnilyzer/deployment/broker/analytics.json` | `33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a` |
| `/etc/omnilyzer/deployment/dev/analytics-executor.json` | `33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a` |
| broker `analytics-v2-source.conf` | `329a545dad0d4224adf9c073ddc7c3693a08bdef129a694576d8017cb6c77fe7` |
| executor `analytics-v2-source.conf` | `b41e7816b650e55c9193404760216e94810882c080cb1b29f72d0759b5750fac` |
| `/etc/omnilyzer/deployment/broker/dev.json` | `6c690182f845edb7372ca555530dd5e49c27e13a8b338907740ea68ad5eb08a6` |

The new workflow authority rotation and exact boot cutover were subsequently
**explicitly approved and performed**, as recorded above. The c401 baseline
decision was not silently extended to new trust-anchor bytes. The Product
Owner supplied that precise decision and exact-source policy alternative; compensating controls are pinned
preimages/payloads, negative boundary tests, complete native read-only
component admission, durable rollback custody and actual post-switch source,
private health and socket checks. A separately approved fresh Task014 run
still requires every checklist prerequisite. Reuse immutable Task01344025756074
image `sha256:c155f1083fdc40da14f55123b45adde82d81491a7d39ec6c81fe22d9d64853a6`;
never rerun consumed44890393889, reset replay, rebuild or re-sign. PROD stays
behind separate explicit approval after real DEV acceptance.

## Historical diagnosis and qualification preceding those outcomes

Statements below describe their dated pre-install state; the actual outcome
above supersedes their availability and installation status.

## Current native diagnosis and supervisor correction — 5 December 2026

The availability statements below are historical. Authorized read-only SSH as
`trust`, with root reading protected files and `runuser -u omnilyzer-executor`
for UID991 checks, now works. No access-policy change or owner-relayed output
is needed. No protected file, service, network endpoint or replay was changed.

The installed supervisor (SHA256
`e6db998859197bf3454a183ca4c26fc9e80787e5ad4cc82f90b4d37bb4d1e57c`)
imports `analytics-app-candidate` and requires first-successor schema3.
Actual executor and broker configs are schema4, both SHA256
`de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc`,
selecting immutable source `330f3255f0067b9ddbe30d50466830bd71a55a11`.
The candidate loader rejects these bytes; the selected 330f loader accepts
them as UID991. This is an observed admission failure before route checks.
The exact original incident sequence causing the present drift is unproven.

A separate live mismatch remains. Both exact signed-image containers are
running and Docker-healthy, and the 330f guard verifies their immutable
images, identities and isolation. However, dynamic addresses differ from
root-retained OAT and the still unchanged generation2 switched journal:

| Endpoint | Current address | Journal/OAT address |
| --- | --- | --- |
| original blue, CID `227318fc3e8f4a9e2c6b6a6a269f4a2de4052c785ac05014d77a30c93fc4fb47` | 172.20.0.2 | 172.20.0.3 |
| signed 0.16.0 green, CID `c160029c449cbdf37f35515dd25e5e2235cdeb08f3eebe6525fee17d2d839432` | 172.20.0.3 | 172.20.0.4 |
| PostgreSQL, CID `89db499012330af299626cb625347c13ef1b3c6851e6f60bb3a8e454a8be121d` | 172.20.0.4 | no database address authority in the route journal |

All three endpoints use dynamic IPAM on the same existing internal bridge.
RootlessKit reports only the unchanged Canary 3020 rule, no 3141 or 3142.
The journal raw SHA256 is
`284ef19a135a519d3412ff2a013ff365eae0f432bd4dd8f689e0681b7c548917`.
Root OAT `returned016.json` still records the same generation2 journal and
its raw SHA256 is `db9db5123b576a7dff560728e00f2b2ada060d83716478b2b65ef057716cd3f5`.
Root OAT `result.json` records historical database/replay preservation PASS;
that historical test is not acceptance of the current outage.

The root final receipt is present as root:root 0600, single-link, with the
expected SHA256 `e1efe4109156c6c0116a806dc287f7edbd6e828973db77f2fe4f6d2ceaa5d341`.
The legacy completion certificate is absent (`FileNotFoundError`), so recovery
cutover's separate certificate prerequisite is genuinely outstanding. The
immutable read-only SQLite query shows the old successful run 43838827603
absent after normal retention and failed run 44890393889 still `consumed`.
Replay bytes before/after the query match SHA256
`25b33412928392786fc547a1b97b683e94eb650567508b6bd9ffdc454e651a35`;
no WAL, SHM or rollback-journal sidecar was present. No replay reset is needed
or allowed. PostgreSQL still mounts the original named volume
`omnilyzer-analytics-pg16-dev` read/write and admin-secret bind read-only;
Docker reports no configured database health result; a bounded `pg_isready`
probe returned accepting connections. A verified restorable
database recovery point has not been established by these inspections.

The proposed supervisor correction selects schema3's fixed candidate or
schema4's exact SHA-named root from bounded, single-link, root:991 0640
configuration, verifies root-owned ancestors and invokes the existing full
source loader before observing routes. It rejects preloaded product modules
and a changed source selection. Ordinary monitoring follows either slot in
the validated journal without requiring a retired dormant container. It
retains exact endpoint, route inventory, Canary, readiness and liveness
checks; ordinary mode never restores a route, even at startup.

The corrected script SHA256 is
`5beeb389202fdca0ecefb445ae3bbec0af1f951c077651666ff24bad87ee5495`.
A hash-checked, uninstalled copy was evaluated with Python `-I -B` as actual
host UID991 (Python 3.12.3, outside the systemd service namespace):
`_root_approved_sources()` PASS, `ordinary=True`; `_snapshot()` HOLD
`journal image/endpoint drifted`, as required. This fixes source admission
only. It is not an installed change or independent approval. The PR316 app
archive, manifest and PR317 source-stage pins remain unchanged.

Source regression: `umask 000; python3 -m unittest
deployment.tests.test_analytics_loopback_guard
deployment.tests.test_analytics_dev_activation_inputs
deployment.tests.test_analytics_executor_service_bootstrap` passed 108 tests
on michael-laptop, Python 3.14. This includes 13 focused supervisor tests;
the logged bootstrap denials are expected negative cases. The earlier test
invocation named a nonexistent `test_analytics_executor_service_config` module
and failed discovery after its other 82 tests passed; the corrected command
above includes the actual config/loader tests in the bootstrap test module.
Native tests and source review are developer evidence, not independent QA.

### Owner-approved scope and exact boot recovery operator

Michael explicitly approved the database-affecting maintenance scope after the
proposal above. The scope decision is satisfied and must not be requested
again. This approval preserves the existing independent-review and recovery
requirements; it does not authorize self-approval, Task014 or PROD.

The implementation is now
`deployment/operators/m05_dev_boot_baseline_recovery.py`, intended fixed root
location `/usr/local/libexec/omnilyzer-m05-dev-boot-baseline-recovery.py`
(root:root 0500, single-link). SHA256:
`d2564cedd11755581984f553e25b1975fe2672fbf438dd3e296a141d56ebbddc`.
It remains uninstalled. The source-only copy is in the existing user-owned
`.delivery/m05-pr316-recovery-cutover-baa5-20261205` handoff.

Its read-only matrix passed all **11/11** checks on actual DEV as root with
Python3.12.3: host, unused transaction, qualified Docker29.8.1/API1.56,
protected source/config/journal/replay/OAT preimages, the original 76-file
source closure, both supervisor payloads, exact three-container inventory,
database TCP readiness, exact boot service state, and UID991 image/routing.
This is preflight evidence, not deployment authorization or service recovery.

The operator's only proposed mutations are a one-use root0700 rollback
custody directory, stopping/starting the existing loopback and three exact
containers, their endpoint configurations, the exact reviewed supervisor
replacement and one private green3141 rule. Broker/executor/socket stay in
the recorded inactive/disabled state. All before-images and directory entries
must be durable before the first stop. The payload is rehashed at custody
creation to deny a swap after preflight. Stops must confirm non-running
containers and a clean PostgreSQL exit. Dynamic rollback restores the exact
original address, aliases and null IPAM configuration. A foreign route or
Canary ID, uncertain command or incomplete rollback is retained as HOLD;
only the confirmed route created by this attempt may be removed.

`python3 -m unittest deployment.tests.test_m05_dev_boot_baseline_recovery`
passed **21/21** on michael-laptop. These are simulated privileged boundary
checks, including complete success, partial failure, directory fsync ordering,
payload swap, unknown route, changed Canary, unclean database stop, command
ambiguity and failed rollback. They are author evidence, not independent QA.

The separate native qualification
`deployment/tests/accept_m05_boot_network_rollback.py`, SHA256
`37193d00d182c12b2ef5da62b231c26e0ef3e4a5674e058bc5ca39320c6cb5e8`,
ran as UID991 against the existing rootless Docker. It used three constrained
empty fixtures and a disposable internal network, no real volume/secret,
registry pull or host port. Both complete static readdress plus dynamic
rollback, and interruption after one endpoint change, passed; all fixtures
were removed. This proves that Docker boundary, not live PostgreSQL data
restore or the complete privileged service transaction.

The initial fixture incorrectly inherited the PostgreSQL image's implicit
anonymous VOLUME. Its three empty anonymous volumes were identified by
fixture-labelled container events and removed after confirming no container
used them; the corrected fixture overrides the VOLUME with empty tmpfs and
removes fixture-owned anonymous volumes during cleanup. A subsequent native
rollback exposed CLI `network connect` producing `IPAMConfig={}` rather than
the original null. Both operator and fixture now use the existing local
Engine API with explicit JSON null for dynamic rollback; the original null
assertion was retained. See [Docker connect semantics](https://docs.docker.com/reference/cli/docker/network/connect/)
and [Moby's stopped-container endpoint implementation](https://github.com/moby/moby/blob/master/daemon/container_operations.go).
The installed-engine native test, rather than current master, is the evidence
for Docker29.8.1 behavior.

No real Analytics/PostgreSQL container, protected source, service, route,
replay or journal was changed by this qualification. The original accepted
OAT is retained for unchanged database/schema boundaries; a new database
restore has not been performed or claimed. The existing independent exact
source/operator review is still unassigned. After that gate is satisfied,
re-run the same read-only matrix immediately before the already scope-approved
transaction; verify actual private health and rollback outcome before the
separate legacy-certificate/source-cutover/Task014 path.

### Bounded maintenance proposal — scope approved; live execution gates remain

The existing four-file cutover cannot recover this boot state and must not
be run unchanged: broker/socket are inactive and loopback auto-restarts;
the operator requires the specifically recorded earlier failed units and
healthy signed 0.16.0 loopback. Do not broaden that assertion to arbitrary
inactive services merely to pass.

A reviewed recovery must preserve the journal/OAT and original three CIDs,
image digests, database volume, secrets and aliases. Restoring the proven
blue `.3` and green `.4` endpoints necessarily also moves the PostgreSQL
endpoint currently occupying `.4`. Its database credentials use the existing
DNS alias `omnilyzer-analytics-pg16-dev:5432`; no credential or schema change
is proposed. `.2` can be proposed as the database's new reserved address,
but is not claimed as a previously authorized historical address.

Before any mutation, the exact reviewed operator must verify the three-CID
closed network inventory, network identity, isolation and health, actual
loaded service definitions, all protected source/config preimages, journal
and replay hashes, database volume identity and usable recovery evidence.
It must preserve durable root-only before-images including IPAM and aliases,
the existing supervisor bytes and complete prior service states. Reject an
extra endpoint or changed state. Database queries must be read-only and
bounded; no tenant records or credentials go into output.

The proposed transaction is a bounded private DEV interruption: stop the
loopback restart loop and both app containers, gracefully stop PostgreSQL,
restore only these endpoints to the reviewed static allocation on the same
bridge, start the same database container and verify health/DNS, then start
the same app containers and verify their exact image identities and health.
Install only the separately reviewed supervisor bytes with a durable backup;
restore the single exact private signed-green 3141 route while preserving
Canary, then start that supervisor and verify its loaded source plus health.
Do not start broker/socket until their separate reviewed recovery conditions
are met. No Compose recreation, image pull, database migration or replay write.

Any failure must stop promotion, preserve the failing afterstate and restore
the original endpoint/IPAM/alias assignments and exact supervisor bytes from
the durable preimages, returning the three original containers to their
prior running state and private routes/services to their recorded baseline.
A partial or unverified rollback is HOLD, never an automatic retry. Actual
rollback acceptance is still missing; this plan is not a tested root operator.

Michael Trust Hansen owns approval of the exact database-affecting DEV
maintenance scope and recovery assets. The separately accountable independent
reviewer for the exact source/operator remains unassigned; author tests and
Michael's acceptance of author review do not claim independence. No new
Task014 or PROD is authorized by this proposal. Next execution requires the
reviewed exact operator, owner permission and verified rollback prerequisite;
the consumed run 44890393889 remains immutable.

## Proven root afterstate and target

Root-native owner output identified current broker and executor JSON SHA256, both de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc. The old protected installer module SHA256 is cc7dfd7fb022a01772bb2f18fd1705f6e4f15e706903e4b47c8833b7d7f9ac5b. Two currently selected systemd drop-ins SHA256 are 43bcd3234c8428cedd5d4bda06db3a0b4144c1275ca2121230046affe4f89342 (broker) and fa635a6d8321cf202487aca19abafaf20f62af38f9f9fb5d55892b7b82511ea6 (executor).

Original live root: 330f3255f0067b9ddbe30d50466830bd71a55a11. Proposed new root: 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 (draft PR316).
Old broker active, executor FAILED exit-code, socket FAILED service-start-limit-hit, signed0.16.0 green private readyz HTTP200. This operator deliberately does NOT demand an initially active socket.

All 76 original root-owned source files have been compared read-only to the cfc Git revision: 74 byte-identical, exactly 2 modified: deployment/analytics_executor.py SHA256 34de557ca2d5e63adb6cc5c18c827dd5f266040e699525670d21c9667b84f5ff, deployment/analytics_route_journal.py SHA256 b4029a2a1f152ac7848ff2b9e73e9fb8a6ce40101b58cb301d57fb82730171cc. New SHA root must be immutably stage-installed and verified independently via draft PR317 before cutover.

## Proposed four exact root configuration outputs

- Broker JSON (root:990 0640) SHA256: 09d54fac2ed1be212d64db42d8d1570dbc4849614c5a108fa6e6c1adf5fb8386.
- Executor JSON (root:991 0640) SHA256: 09d54fac2ed1be212d64db42d8d1570dbc4849614c5a108fa6e6c1adf5fb8386.
- Broker systemd drop-in (root:root 0644) SHA256: a85e2f8bd49f1c79ae5683506e58065ceebbf0784b6ce395dcdba8652aa7b529.
- Executor systemd drop-in (root:root 0644) SHA256: 6b0b1b4619dbe34037cfe12e35181daf516ba34266cbeff7a31d51f23ab722de.

Broker and executor JSON remain byte-identical. Only source commit + two source_sha256 entry hashes differ from old JSON; all original security controls, identity, owner, workflow630, route, environment and remaining 24 hashes are retained. Each systemd drop-in replaces exactly one WorkingDirectory reference. The new review artifacts are UID1005 private mode0400, not root-installed.

## Exact root cutover preconditions

The separately reviewed candidate operator, intended path /usr/local/libexec/omnilyzer-m05-legacy-recovery-cutover-cfc.py, will require root:root mode0500, single-link, exact path and pinned source hash. Its only valid actions are --preflight and --switch.

Before any service mutation, validate:
1. Four live root-owned current configuration preimages with exact owner-native SHA256, four proposed UID1005 review payloads with exact expected new SHA256, strict unchanged OIDC/owner policies, and source config schema4.
2. Newly staged root:root SHA-named cfc source root, exact 76-file root-owned manifest closure with no extra modules; all source SHA256 must match the independent pinned full manifest. Existing root330f remains untouched.
3. Owner-root final0.16 receipt SHA256 e1efe4109156c6c0116a806dc287f7edbd6e828973db77f2fe4f6d2ceaa5d341 and all four OAT root0600 receipts. Confirm gen1 switched to restored then gen2 switched under original signed0.16 request SHA73071f42, plus current route green signed0.16 OCI and exact container.
4. Historical root:991 mode0440 certificate already minted under UID991 journal by the independently reviewed legacy migration operator. Compare certificate with original OAT raw receipt hashes, original signer source, canonical current journal, immutable OCI/container and root final SHA. No UID991 self-minting.
5. Immutable readonly SQLite replay: old successful run43838827603 status FINISHED or ABSENT; failed run44890393889 status CONSUMED, never replayed, reset or marked FINISHED.
6. Independent UID991 RootlessKit container/image/route check from SHA-pinned cfc source, broker active, loopback active, private readyz200, executor exactly FAILED exit-code and socket exactly FAILED service-start-limit-hit. Any changed state is HOLD.
7. New root0700 cutover journal must be unused. No existing temp backups. No configuration path or root source may be symlinked, mutable, group-writable or wrong owner.

## Transaction design and rollback

After all preflight checks, write a root-only rollback journal and exact old config bytes before stopping the broker. Stop broker and failed socket, install exactly four reviewed new config bytes atomically, daemon-reload systemd, reset failed state of only the known executor/socket units, start new socket and broker, and verify source selection and signed0.16 live health. No Docker/container, replay/JTI, PostgreSQL or PROD mutation.

If any step fails: stop new broker/socket; restore all FOUR original root config bytes atomically; daemon-reload; start only original broker and verify original0.16 HTTP200. The old socket was failed before this transaction; leave it stopped/fail-closed, do not falsely call it healthy. Preserve exact rollback receipt and original snapshots. An ambiguous or incomplete rollback is HOLD for manual reconciliation, never blind retry.

An active new socket alone is NOT proof of working executor, and is NOT permission to dispatch Task014. After root switch, separate actual UID991 startup, authenticated request chain, rollback route and original signed0.16 verification are required. The consumed failed Task014 #44890393889 must never be rerun.

## Test evidence and outstanding gates

7/7 source-only positive/negative tests PASSED. All systemctl, journal write, root config replacement operations were MOCKED. Missing certificate denies before service mutation. Exact known failed socket state is required. Simulated new socket start failure restores old bytes and does not restart old failed socket. Current nonroot connected session cannot access actual protected credentials or execute root due no_new_privs.

Pending: truly independent M04 review of both PR316 and PR317 plus this operator, root-only positive verification of source stage and historical completion, actual root preflight, approved immutable source installation and controlled source cutover. No operation should be considered production-ready based on this document or synthetic test suite alone. PROD unchanged.

### M04 storage durability review amendment

In addition to fsync on each root-only preimage file, the bounded cutover operator now fsyncs the rollback directory and its parent after creating all four preimage files plus the complete manifest, BEFORE it stops the broker. The same directory metadata fsync is performed after the success marker and the fail-closed rollback marker. The preimage journal persists even on failure. This addresses the power-loss window in which file data might be durable but parent directory entries for the only trusted rollback copies are not. Source-only simulated service tests still pass; real native-root filesystem crash/recovery tests remain mandatory.

### Independent M04 rollback-path correction

The previous root cutover source caught and silently discarded failures in the
rollback handler while preserving only the original cutover exception. Thus a
partial restoration could leave one or more protected JSON/drop-in files on the
new source and still look superficially identical to a safe rollback HOLD.
That is not an acceptable incident recovery claim.

The revised source now, after attempting restoration, **reads back each exact
original preimage** using the existing root owner, group, mode, single-link and
stable-FD verifier. It requires both old failed units remain inactive before
restarting the original broker, then independently verifies old WorkingDirectory
and signed0.16 private readiness before writing the explicit
`ROLLBACK_TO_330F_FAILCLOSED` root receipt.

If any protected file, service or metadata cannot be restored, it attempts to
fsync the distinct `ROLLBACK_UNVERIFIED_HOLD` root receipt and raises a
different hard failure; it **must not** falsely write the successful rollback
marker, start the old failed socket or auto-retry a consumed Task014. Even if
the disk prevents this marker, the original root-only preimages remain, and
manual native-root afterstate inspection is mandatory.

9/9 source-only tests PASS, including simulated interrupted second rollback
write, byte-content mismatch during restoration, correct stop/start order and
exact returned root config. Systemd operations and file writes were MOCKED.
These are necessary negative controls, not a native-root recovery acceptance.

Before any source stage, independent M04 must also review PR317's latest pinned
protected-importer SHA256 check and confirm the actual root-only importer
metadata. Neither this amendment nor GitHub Repository Quality authorizes a
new Task014 run or a new privileged maintenance operation.

## 22 November 2026 source correction - supersedes cfc pre-install hashes

PR316 source HEAD 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 fixes the independent CodeRabbit
root chown race, replay writer lifetime, source-probe binding and certificate
publication ordering. The source-only security test group passed 75/75 on
small-laptop. The root-installed 330f application remains untouched.

The revised source-stage manifest and two immutable replacement payloads are
in the separate, user-owned DEV review handoff
`.delivery/m05-pr316-source-stage-17972-20261122/`. Four exact cutover
payloads are in `.delivery/m05-pr316-recovery-cutover-17972-20261122/`.
No previous cfc input hash or native-root PASS is sufficient for the new
target; an exact independent review of this version, renewed root read-only
preflight and owner-approved controlled DEV recovery are mandatory before any
stage/cutover. No Task014 JTI replay or PROD change is allowed.

## Current source - 24 November 2026

Prior root target 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 is superseded by fcd56406e350b9b20ba107f357d18c0dfb7e6985. The corrected root attestation uses a separate root-controlled staging directory. New reviewed source-stage manifest SHA256 dded55ab8a8773c74ba5ac909628cf266849b1e09c66bcc9ee6c75710494d645 and new stage operator SHA256 fc15016de7525804d766c1dccf19957d1675e5e2bf8800b321196c5531e08295. All four future cutover payload hashes are pinned in the current operator, stored privately under .delivery/m05-pr316-recovery-cutover-fcd564-20261124/payload. Historical root verification must not be reused for this revised operator.

## Current verified candidate - 4 December 2026

The cutover permits only the exact historical signed Analytics0.16.0 generation2 green route, verified by stable_legacy_state() before changes. Older ordinary generation2 routes without a durable completion receipt remain outside this source-specific recovery path and HOLD. No old FINISHED replay row alone becomes a release approval.
Current target de66cb459eaeb801e52e8346643dacb98b9d61dc, manifest SHA256 b08bfb4d8d2c4217e4c5be252ee0a4b9ea14aade8a4ede01999171637341955c, source-stage operator SHA256 0b847d9162ba6d24a72199940c172550d14ea6306bea1f104d8565f9f62c6ee7. Four new cutover payloads at .delivery/m05-pr316-recovery-cutover-de66-20261204/payload; their signed source_sha256 values are now checked against the manifest replacement SHA256 by source-only regression tests. No root mutation or Task014 dispatch is implied.

## Current corrected source (5 December 2026)

Earlier target and availability statements are historical. The source candidate is `d4366d8f4352690173d9452223e84827b102be70`; manifest SHA256 is `c634ca71eac56e76560e53d30fac3148c41158bd283677c626254f0e78d98a9c`. The new source-only review files live under `.delivery/m05-pr316-recovery-cutover-d436-20261205`; see Issue #281 for actual DEV status. No root operation is authorized by these files.

## Bounded probe correction

Source target `baa5e1ded66343fd1c2a257771e1e76bd5a86897` supersedes the previous target. Manifest SHA256 `5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a`. Source-only handoff; no root operation is authorized.
