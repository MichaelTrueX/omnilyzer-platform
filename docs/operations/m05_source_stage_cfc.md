# M05 Task14B P0 - PR316 exact immutable source-stage handover

Status: DRAFT REVIEW ONLY / ROOT NOT EXECUTED / NO LIVE DEV CHANGE / NO PROD.

- Signed Analytics0.16.0 remains green and private ready HTTP200.
- Current immutable root source: 330f3255f0067b9ddbe30d50466830bd71a55a11.
- Target reviewed app source: 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 (draft PR316).
- Existing root-owned immutable source contains 76 root:root 0644 files and 9 root:root 0755 directories. Exact Git source diff requires ONLY 2 runtime replacements: analytics_executor.py and analytics_route_journal.py. Other 74 files unchanged.
- Destination new root SHA-named directory and the exclusive staging directory are ABSENT.
- New root-source-stage-reviewed.py reuses the original, protected, root-only installer at /opt/omnilyzer/deployment/.m05-ordinary-reviewed-source-f4a69fc9a3afa361255365ed6d19419bcb58c1c8 and original audited stage+atomic rename functions. The 76-file runtime excludes the source-installer module, so it must not be imported from the runtime source.
- New operator installation destination: /usr/local/libexec/omnilyzer-m05-ordinary-source-stage-cfc.py, root:root mode0500 and one link. No existing file is overwritten.
- Exact root operator source SHA256 01f2e7aee65a40dcf95e314b92d8548bf8e60d553e734cb7f0dddc365c7e0c0e.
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

## Current target source revision - 24 November 2026

Previous target 17972bff312a3df7c6e5e4f3d83b239b9b11aba1 is superseded. The updated reviewed source is fcd56406e350b9b20ba107f357d18c0dfb7e6985.
The root operator now binds manifest dded55ab8a8773c74ba5ac909628cf266849b1e09c66bcc9ee6c75710494d645 at .delivery/m05-pr316-source-stage-fcd564-20261124/manifest.json. The 76-file baseline and two replacement SHA256 values have not changed. Earlier recorded positive root attestation does not apply to this new target.

## Current verified source candidate - 4 December 2026

Earlier target fcd56406 is superseded. Current staged source is de66cb459eaeb801e52e8346643dacb98b9d61dc with exact 76-file manifest SHA256 b08bfb4d8d2c4217e4c5be252ee0a4b9ea14aade8a4ede01999171637341955c. Replacement analytics_route_journal.py SHA256 e7c2e79cda8b58b7958482872d31597cc477dad79960bd87e88f6e61493b4e6a. This is source-only. The original root provenance acceptance is not valid for updated code; repeat read-only native root verification after independent review.

## Current source correction (5 December 2026)

The earlier status and hashes above are historical. The reviewed source candidate is `d4366d8f4352690173d9452223e84827b102be70`, with manifest SHA256 `c634ca71eac56e76560e53d30fac3148c41158bd283677c626254f0e78d98a9c`. This is source-only and grants no root action. Current DEV availability is documented in Issue #281.

## Bounded probe correction

Target `baa5e1ded66343fd1c2a257771e1e76bd5a86897` supersedes the previous target. Manifest SHA256 `5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a`. Source review only; no root approval.
