#!/bin/bash
# File: services/identity/ops/run-s01-workflow-live-write.sh
# Purpose: Launch the one-time owner-approved S01 workflow QA on private DEV.
# Related: check_s01_workflow_live_write.cjs and SHSLearningStudio PR #817.
set -euo pipefail

# Check the local owner and preserve the TTY for attended approval.
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != --preflight ) ||
      "$(/usr/bin/id -u)" != 1000 || "$(/usr/bin/hostname -s)" != truexdevelopment ]]; then
    printf '%s\n' 'Kør fra trusthansen-terminalen på truexdevelopment, evt. med --preflight.' >&2
    exit 2
fi

# Verify the protected stage and reviewed harness bytes before passing control.
stage=/home/trusthansen/.local/share/s01-workflow-live-write-20261207
harness="$stage/check_s01_workflow_live_write.cjs"
test -d "$stage" && test ! -L "$stage" && test "$(/usr/bin/stat -c '%u:%g:%a' "$stage")" = 1000:1000:700
test -f "$harness" && test ! -L "$harness" && test "$(/usr/bin/stat -c '%u:%g:%a:%h' "$harness")" = 1000:1000:400:1
printf '%s  %s\n' 38b1aa1fc831638921695b7134514e559bd42e3060b64f8a5dc0c8c4862a3e3a "$harness" | /usr/bin/sha256sum -c -
exec /home/trusthansen/.nvm/versions/node/v22.23.3/bin/node "$harness" "$@"
