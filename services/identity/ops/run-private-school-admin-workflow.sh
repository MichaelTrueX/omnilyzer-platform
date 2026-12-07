#!/bin/bash
# File: services/identity/ops/run-private-school-admin-workflow.sh
# Purpose: Run the reviewed S01 workflow build upgrade from the owner terminal.
# Related: school_admin_dev_ui_install.py and SHSLearningStudio PR #817.
set -euo pipefail

# Preserve the real owner TTY for sudo and the scope approval prompt.
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != rollback ) || ! -t 0 || ! -t 1 ||
      "$(/usr/bin/id -u)" != 1000 || "$(/usr/bin/hostname -s)" != truexdevelopment ]]; then
    printf '%s\n' 'Kør fra trusthansen-terminalen på truexdevelopment med valgfrit rollback af læreplanssiden.' >&2
    exit 2
fi

mode=workflow
if [[ "$#" -eq 1 ]]; then
    mode=rollback-workflow
fi

# Read through a separate descriptor and run only the exact reviewed bytes.
exec /usr/bin/sudo /usr/bin/python3 -I -B -c '
import hashlib
import os
import stat
import sys

path, expected, *args = sys.argv[1:]
flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
with os.fdopen(os.open(path, flags), "rb") as source_file:
    info = os.fstat(source_file.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 1000
            or stat.S_IMODE(info.st_mode) != 0o400 or not 0 < info.st_size <= 65536):
        sys.exit("Installationsfilens ejer, rettigheder eller størrelse matcher ikke")
    source = source_file.read(65537)
if hashlib.sha256(source).hexdigest() != expected:
    sys.exit("Installerens checksum matcher ikke")
filename = "school_admin_dev_ui_install.py"
sys.argv = [filename, *args]
exec(compile(source, filename, "exec"), {"__name__": "__main__"})
' /home/trusthansen/.local/share/s01-school-admin-workflow-20261207/school_admin_dev_ui_install.py \
  4f3c53ea219cf265e32a0d883768b31d794c28b47440d37398f8ad199216d862 "$mode"
