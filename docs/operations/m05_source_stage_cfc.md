## Completion reconciliation and retained Docker29 correction — 5 December 2026

Current candidate-root correction: target `90165c211c218588b3ca34e69ab4a8b26c4858c9`, manifest SHA256 `bf4bb08305c54e48cb57a89ea70078114f2e37ac75c6e3017833c11e2f2de40f`,
stage operator SHA256 `499123c218b4478ef38f613f9a0219f309478ab04d4039f15718c5052921e8bd`.
Handoff `.delivery/m05-pr316-source-stage-9016-20261205`. Only first-install
runtime bytes change from installed270e, binding ordinary candidate Compose to
the same protected generation4 loader root. No installed source patch; no
certificate remint, workflow/replay change, service operation or Task014 retry.
Task01447508092399 is spent with slot_empty; next actual recovery and fresh
request require their exact reviewed owner authority. Earlier records follow.


Current correction: target `270eddbdf09309d7c62d903fc054c75e7be75a67`, manifest SHA256 `92026eaeb1b179645068bb4b52ce57f0a4849353672894529073c7d812b852ab`,
operator SHA256 `737cf22fff9d895f5474b0b87f051124dfdcd5ab33ccf4184def6588ab05e256`.
Three runtime replacements remain the same fixed paths; executor/journal bytes
include the 09:36 UTC exact-cd3f review fixes. First-install and all 73 other
runtime bytes are unchanged. New handoff `.delivery/m05-pr316-source-stage-270e-20261205`.
This is source-only, not permission to replace an installed operator or stage.
The already recovered cd3f runtime and original operators/custodies remain intact.
Below is the superseded cd3f installation record.


Current target runtime is `cd3f1904baac54ba7d58fdb06223ce5fd4465ad2`.
The existing76-file330f inventory is preserved with exactly THREE replacements:
executor, route journal and now analytics_first_install.py. The third change
uses supported Docker --timeout instead of deprecated --time in both exact-ID
stops; ID acknowledgement remains strict. Manifest SHA256 `2842b4716a49a0f674973535880553e08691a4ed3b91162540f305a7dbfaec22`.
New user-owned handoff: `.delivery/m05-pr316-source-stage-cd3f-20261205`.
This stages a new immutable root only after exact-source authority. It grants
no live install/cutover, pending-retirement recovery or Task014 retry. Installed
baa5 source and previous stage/operator/evidence remain historical and intact.

Runtime cd3f also fixes the current M04 completion findings: exact receipt
reconciliation after interrupted COMMIT, full original JTI/run/attempt binding,
and a generation2 coordinator test calling the real SQLite/journal finalizer.
The shared replay implementation/schema is unchanged. The separately invoked
legacy migration now validates descriptor-bound custody/integrity/schema;
it is not part of this runtime archive and its previously issued certificate
is preserved. Neither correction authorizes reissuing it. Stage operator
SHA256 `259c6e0a13d894f0b3bb88855f39fc25e19501aa2e76514f51ea57a5868aa5bb`.
Prior approval for runtime68b8/recovery4de0 is historical; current exact-source
review and release requirements must be reconciled before privileged action.

# M05 Task14B P0 - PR316 exact immutable source-stage handover

Status: DRAFT REVIEW ONLY / ROOT NOT EXECUTED / NO LIVE DEV CHANGE / NO PROD.

- Signed Analytics0.16.0 remains green and private ready HTTP200.
- Current immutable root source: 330f3255f0067b9ddbe30d50466830bd71a55a11.
- Target reviewed app source: 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 (draft PR316).
- Existing root-owned immutable source contains 76 root:root 0644 files and 9 root:root 0755 directories. Exact Git source diff requires ONLY 2 runtime replacements: analytics_executor.py and analytics_route_journal.py. Other 74 files unchanged.
- Destination new root SHA-named directory and the exclusive staging directory are ABSENT.
- New root-source-stage-reviewed.py reuses the original, protected, root-only installer at /opt/omnilyzer/deployment/.m05-ordinary-reviewed-source-f4a69fc9a3afa361255365ed6d19419bcb58c1c8 and original audited stage+atomic rename functions. The 76-file runtime excludes the source-installer module, so it must not be imported from the runtime source.
- New operator installation destination: /usr/local/libexec/omnilyzer-m05-ordinary-source-stage-cfc.py, root:root mode0500 and one link. No existing file is overwritten.
- **Current proposed root operator source SHA256 0da493f19704da9b5271f17371f0574dfa4b38013e89fd713353c4633c677c8f.** The earlier operator 01f2e7aee65a40dcf95e314b92d8548bf8e60d553e734cb7f0dddc365c7e0c0e is superseded and MUST NOT be installed for this reviewed recovery transaction.
- Exact canonical 76-file manifest SHA256 1d57383e82b7f0efe9f6b28a6d7168ad3736c9dd2a2f75d59b54b8ac1cbb8f5a (user 1005:1005 mode0400, one link).
- Reviewed replacements:
  - deployment/analytics_executor.py SHA256 34de557ca2d5e63adb6cc5c18c827dd5f266040e699525670d21c9667b84f5ff
  - deployment/analytics_route_journal.py SHA256 b4029a2a1f152ac7848ff2b9e73e9fb8a6ce40101b58cb301d57fb82730171cc
- Root operator has only --check (read-only) and --stage (one-time new immutable 76-file source creation), with original root-only identity and exact hash checks. No broker/executor socket, service, Docker, OCI image, replay/JTI, database, Task014 dispatch, OAT certificate or PROD mutation.
- The unprivileged 76-file source/2-replacement identity test PASSED, but positive native-root --check and --stage were NOT performed; UID1005 cannot inspect the original root0500 installer code.
- The separate target source approval remains UNSIGNED. Draft handover does not authorize a release or privileged operation.

## Remaining gates

1. Independent M04 approval of exact root-operator source SHA256, reviewed replacement hashes and existing protected installer import boundary.
2. Native owner-root verify exact operator and source approval, then read-only --check. No root --stage before M04 approval.
3. On approved source-stage success, separately prepare the legacy OAT root 0440 certificate, protected source config/systemd switch and rollback plan; executor/socket are currently failed from Task014 #44890393889 and must not simply be reset.
4. Only after actual attested UID991 recovery and stable signed0.16.0 may one fresh signed0.16.1 Task014 run/JTI be dispatched. Previously failed run is consumed. PROD unchanged.


## Independent source review amendment: protected installer content trust

The previous source-only operator inherited the approved 76-file root source
admission, but imported a separate root-only installer without first binding
the actual imported module bytes to the owner's new root SHA256 evidence.
That is an explicit **security defect**, not merely a missing test.

The revised operator rejects if the root-protected pre-existing
`deployment/analytics_isolated_source_install.py` does not match the exact
owner-root SHA256
`cc7dfd7fb022a01772bb2f18fd1705f6e4f15e706903e4b47c8833b7d7f9ac5b`
before any importer executes. Its parent directories and file must also pass
the existing exact root-only, non-symlinked ownership/link-count metadata
check. It refuses any previously loaded `deployment` Python module to
prevent import-cache substitution, then checks the imported module origin.

Source-only tests: 4/4 PASS, including original Git module vs owner-root
SHA, mutation-rejection BEFORE import or stage, preloaded-package denial,
and positive isolated 76/76-file source closure with exact two replacements.
Those source-only checks are NOT a claim that UID1005 read the protected root
module or that native-root `--check`/stage passed.

M04 must verify **actual** protected installer file mode, UID/GID, hash and
full import dependency trust under native root before approving its one-use
source stage. An unexpected mode remains HOLD, never a reason to weaken the
predicate or repeat a failed privileged source stage.

## M04 root import-closure correction - exact PR318 review amendment (21 Nov 2026)

The protected importer `analytics_isolated_source_install.py` imports additional privileged Python code from its existing root-only historical source package. Checking the main importer hash alone was not a complete imported-source integrity proof.

The amended **existing** root-only operator verifies all **61 statically identified importable source members** *before* adding the private source package to Python's module search path or importing a `deployment` module. The 45 members already covered by the exact SHA-pinned 76-file historical baseline reuse its hashes. The 16 outside that baseline have separate exact source SHA256 pins derived from the immutable PR316 cfc Git source, including the original importer and `release/__init__.py`. Each file requires root ownership, one link, a non-symlinked root-controlled ancestor chain, stable read metadata, no group/other writable mode, and exact SHA256. Preloaded `deployment` or `release` modules are rejected. The original 76-file output stage and all live service/replay boundaries are unchanged.

**Focus QA on omnilyzerdev, source-only:** 7/7 importer-closure tests PASS, including independent AST import-graph equality, Git pinned SHA comparison, simulated closed-source 76/76 assembly, tampered importer rejection, tampered *transitive* source rejection before Python import, preloaded-package rejection, and nonroot invocation denial. Latest candidate SHA256 for the test file: `fce08a5604e4e149515a871908a3a98ebcd546417c89efac163aa3074fce04e6`.

**No native root acceptance yet:** The root-only source package is not readable through UID1005's `no_new_privs` connection. A real root `--check` MUST establish that every installed import source actually matches these pinned reviewed bytes, with the new operator identity and mode, before a single source stage may be authorized. A SHA mismatch is a HARD HOLD and must not be papered over using a hash obtained from the live host. The tested files are staged privately for review only. A separate independent M04 decision and owner-native root cutover/rollback acceptance remain mandatory.

GitHub review location: [PR318](https://github.com/MichaelTrueX/omnilyzer-platform/pull/318), source path `deployment/operators/m05_source_stage_cfc.py`. Do not install the earlier PR317-only version after this amendment.

## Native-root findings and exact original installer mode - 21 Nov 2026

Owner executed the SHA-pinned native-root read-only source preflight and then inspected the four mismatching historical protected files. All four are ordinary root:root single-link **0400** source files. The original `deployment/analytics_isolated_source_install.py` hash is `cc7dfd7fb022a01772bb2f18fd1705f6e4f15e706903e4b47c8833b7d7f9ac5b`, which **exactly matches independently reviewed Git source**. The prior stage operator erroneously demanded 0500 for that **data** file. The repaired stage operator now demands exactly 0400 for the importer; the privileged executable operator retains 0500. Focused 7/7 source-only importer tests PASS. This correction is a tighter file permission check, not a security relaxation.

The following three root-protected files in the historical SCRATCH Python package are **not yet source-qualified** against the independently reviewed 330f runtime manifest:

- `deployment/analytics_active_state_review.py`: observed SHA256 `07850982dfbce02fcb1499445aa42ba27d127c38b4306a82fd42265e376b389c`.
- `deployment/analytics_executor.py`: observed SHA256 `ff55ac11e07209e3a3bd44ff0d69ac32bb0e6c73b1f895ac2b4f62c8975930a1`.
- `deployment/analytics_first_install.py`: observed SHA256 `985cf6f82b9ae23af7bc4f3b0fb2d63bdf97e2f87702b127f8180a1ac3be3ee6`.

None of those three SHA256 values matched an exact file revision in the locally reachable Git history or the currently available source-only delivery manifests. This does NOT prove compromise. It proves **provenance is currently insufficient to execute the historical private SCRATCH import tree with root privileges**. These host-observed hashes must never be adopted as expected pins without independent source provenance. A subsequent root preflight will remain HOLD unless the import dependency source is redesigned or the original exact approved source files can be established independently.

**Delivery boundary:** No native-root source stage, cutover, service restart, Task014 replay mutation, failed-run retry or PROD change is permitted. Reuse the existing immutable source-stage and reviewed root module infrastructure, but bind the actual root-imported dependency bytes to a verified provenance source instead of forcing SCRATCH files to agree with a different source generation. Independent M04 approval remains required before installation.

## Recovery correction for mixed-generation historical SCRATCH files - 21 Nov 2026

The four actual root-only files were inspected by the Product Owner. The SHA256 and mode of `deployment/analytics_isolated_source_install.py` independently match Git source and correct root:root mode0400. **Three** older modules in the SCRATCH directory differ from the immutable 330f runtime source and have no independently established source provenance in the available local repository history. **Their SHA256 values are not adopted as new trusted pins.**

The revised source-stage operator therefore imports across **two already-reviewed roots** rather than asking old private SCRATCH copies to match a different source generation:

1. First verify the original immutable **76-file 330f runtime** against its exact pinned SHA manifest. **All 45 reachable runtime import modules** must be read and loaded from this **ROOT**, never from the historical SCRATCH package.
2. Independently verify the exact **16 installer-only source modules** not present in 330f, including the original importer, from the existing root-only SCRATCH directory against independently reviewed immutable Git source SHA256. The original importer requires root:root 0400; all others require root:root, single link, stable bytes and no group/other write permissions.
3. Reject preloaded `deployment` and `release` modules, disable loading legacy Python bytecode caches with `sys.pycache_prefix = '/dev/null/omnilyzer-m05-no-bytecode-cache'`, select the reviewed 330f `deployment` package and the pinned SCRATCH `release` package, and extend package lookup only to the other verified source root. Assert exact importer origin before publishing any new source.

The source-only test suite now includes positive and negative source SHA checks and a direct assertion that historical SCRATCH runtime files are **not even read** by the stage operator. **8/8 targeted importer tests PASS** on DEV from byte-identical submitted candidate; the earlier cutover 9/9 tests were not changed. Exact new proposed source SHA256: `0da493f19704da9b5271f17371f0574dfa4b38013e89fd713353c4633c677c8f`. Corresponding exact test file SHA256: `06938112927aa417c2a44de1cf4e5546e4d38bab9e478ad741ccce6cf9a9005b`.

The **previous native-root preflight v1** validated all 61 modules against SCRATCH, so it is **no longer applicable** to this design. Its HOLD was correct for the previous design and must never be reinterpreted as a PASS. Before any source installation, a distinct read-only native-root check for this exact split origin is required, along with independent M04 review and Product Owner authorization of any privileged cutover. All three historical SCRATCH hashes remain untrusted but will not be imported. Do not change any existing root file permissions, hashes, services, replay JTI or PROD.

## Exact source for read-only native-root split-import preflight v2 (21 Nov 2026)

The earlier read-only root checker v1 compared all 61 modules to historical SCRATCH and correctly reported a mismatch for that obsolete design. It MUST NOT be re-run as the acceptance gate for the revised source-stage operator.

The exact v2 source is `deployment/operators/m05_readonly_native_root_preflight_v2.py` from the same PR318 head, SHA256 `0adae981f1650e5d04f00b3339a5c894b2ee955d1d31b8b94b42985ddbe9c8b5`. The matching test file is `deployment/tests/test_m05_readonly_native_root_preflight_v2.py`, SHA256 `2097094a7fdf0448ca960dfafc2540486b33a106f08b390b7cb36fa5036850c2`. **4/4 source-only tests PASS**: exact current source-stage operator SHA binding, mocked 45+16 positive closure and two distinct SHA tampering negatives. These tests do **not** substitute for a root-native positive control of the actual protected sources.

The v2 preflight only reads and SHA-verifies the user-owned reviewed stage operator, original signed 76-file manifest, **45 immutable ROOT runtime modules** and **16 root-owned SCRATCH installer-only modules**. It never imports source modules, stages source, alters services, modifies Task014 replay or touches PROD. It must be installed as a new root:root 0500 one-link diagnostic at `/usr/local/libexec/omnilyzer-m05-readonly-native-root-preflight-v2.py` after its exact reviewed bytes are verified. The previous v1 root diagnostic remains untouched. Expected accepted output is `M05_NATIVE_ROOT_READONLY_SPLIT_CLOSURE_PASS module_count=61 runtime_330f=45 importer_extras=16` followed by `M05_NO_INSTALL_NO_SERVICE_CHANGE_NO_REPLAY_NO_PROD`.

The source-stage operator itself is still **NOT installed**, the cfc new immutable source does not exist, the broker remains ACTIVE and executor/socket FAILED, signed0.16.0 readyz is HTTP200, and independent M04 review plus owner-approved cutover gates remain in force.

## Current target source revision - 24 November 2026

Previous target 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 is superseded. The updated reviewed source is fcd56406e350b9b20ba107f357d18c0dfb7e6985.
The root operator now binds manifest dded55ab8a8773c74ba5ac909628cf266849b1e09c66bcc9ee6c75710494d645 at .delivery/m05-pr316-source-stage-fcd564-20261124/manifest.json. The 76-file baseline and two replacement SHA256 values have not changed. Earlier recorded positive root attestation does not apply to this new target.

## Current verified source candidate - 4 December 2026

Earlier target fcd56406 is superseded. Current staged source is de66cb459eaeb801e52e8346643dacb98b9d61dc with exact 76-file manifest SHA256 b08bfb4d8d2c4217e4c5be252ee0a4b9ea14aade8a4ede01999171637341955c. Replacement analytics_route_journal.py SHA256 e7c2e79cda8b58b7958482872d31597cc477dad79960bd87e88f6e61493b4e6a. This is source-only. The original root provenance acceptance is not valid for updated code; repeat read-only native root verification after independent review.

## Current source correction (5 December 2026)

The earlier status and hashes above are historical. The reviewed source candidate is `d4366d8f4352690173d9452223e84827b102be70`, with manifest SHA256 `c634ca71eac56e76560e53d30fac3148c41158bd283677c626254f0e78d98a9c`. This is source-only and grants no root action. Current DEV availability is documented in Issue #281.

## Bounded probe correction

Target `baa5e1ded66343fd1c2a257771e1e76bd5a86897` supersedes the previous target. Manifest SHA256 `5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a`. Source review only; no root approval.
