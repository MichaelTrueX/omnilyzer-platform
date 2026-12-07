#!/bin/bash
# File: services/identity/ops/run-private-bff.sh
# Purpose: Start the reviewed M01 private BFF operator with attached SSH stdin.
# Related: school_admin_dev_bff_install.py and the staged source named below.
set -euo pipefail

# Require the owner to start the operation in the foreground SSH terminal.
if [[ $# -ne 0 || ! -t 0 || ! -t 1 ||
      "$(/usr/bin/id -u)" != 1000 || "$(/usr/bin/hostname -s)" != truexdevelopment ]]; then
    printf '%s\n' 'Kør uden argumenter som trusthansen i SSH-terminalen på truexdevelopment.' >&2
    exit 2
fi

# Preserve the terminal on stdin. Read and verify the source through its own descriptor.
exec /usr/bin/sudo /usr/bin/python3 -I -B -c '
import hashlib
import os
import stat
import sys

path, expected = sys.argv[1:]
flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
with os.fdopen(os.open(path, flags), "rb") as source_file:
    info = os.fstat(source_file.fileno())
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 1000
            or stat.S_IMODE(info.st_mode) != 0o400 or not 0 < info.st_size <= 131072):
        sys.exit("Installationsfilens ejer, rettigheder eller størrelse matcher ikke")
    source = source_file.read(131073)
if hashlib.sha256(source).hexdigest() != expected:
    sys.exit("Installerens checksum matcher ikke")
if not os.isatty(0):
    sys.exit("Godkendelse kræver en åben SSH-terminal")

filename = "school_admin_dev_bff_install.py"
sys.argv = [filename]
exec(compile(source, filename, "exec"), {"__name__": "__main__"})
' /home/trusthansen/.local/share/m01-bff-activate-901b433/school_admin_dev_bff_install.py \
  901b4338924ee0d52aa15afd6e575aac4852ca1a8abeec825992b55abe0010f6
