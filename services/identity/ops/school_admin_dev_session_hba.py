"""File: services/identity/ops/school_admin_dev_session_hba.py
Purpose: Prepare the exact role-specific HBA change for the truexdevelopment
    PostgreSQL 16/main instance and verify its byte-exact reverse.
Related: tests/run_school_admin_pg16.py and the M01 school-admin operations guide.

The command reads a preimage from standard input and prints only SHA-256
receipts. It never opens, replaces or reloads a PostgreSQL configuration.
"""

import hashlib
import sys


# Target: The original HBA digest came from the local DBA readback for DEV.
SESSION_STORE_NAME = "m01_school_admin_dev_identity"
PREIMAGE_SHA256 = "8ee6384e374a4785a2c75f8fa28506bb24e2f9d98e5238ebf70a756e42f163b0"
MAX_HBA_BYTES = 1024 * 1024

# Rule order: Match the dedicated role before any general rules. PostgreSQL's
# replication keyword requires dedicated matches outside the all-database rules.
SESSION_STORE_HBA = (
    f"local all {SESSION_STORE_NAME} reject\n"
    f"local replication {SESSION_STORE_NAME} reject\n"
    f"host {SESSION_STORE_NAME} {SESSION_STORE_NAME} 127.0.0.1/32 scram-sha-256\n"
    f"host all {SESSION_STORE_NAME} 0.0.0.0/0 reject\n"
    f"host all {SESSION_STORE_NAME} ::/0 reject\n"
    f"host replication {SESSION_STORE_NAME} 0.0.0.0/0 reject\n"
    f"host replication {SESSION_STORE_NAME} ::/0 reject\n"
)


# Exact byte transformations for the DBA installation and recovery plans.
def prepare_hba(original: bytes) -> bytes:
    """Return the proposed file after verifying the exact reviewed preimage."""
    if not 0 < len(original) <= MAX_HBA_BYTES:
        raise ValueError("Unexpected DEV HBA preimage size")
    if hashlib.sha256(original).hexdigest() != PREIMAGE_SHA256:
        raise ValueError("DEV HBA preimage differs from the reviewed DBA readback")
    return SESSION_STORE_HBA.encode("ascii") + original


def restore_hba(original: bytes, installed: bytes) -> bytes:
    """Return the reviewed backup only if the installed HBA is the exact plan."""
    if installed != prepare_hba(original):
        raise ValueError("Current DEV HBA differs from the proposed installed file")
    return original


# Review entry point: emit checksums without disclosing the existing rules.
def main() -> int:
    """Print the read-only plan receipt or exit before revealing file contents."""
    original = sys.stdin.buffer.read(MAX_HBA_BYTES + 1)
    try:
        planned = prepare_hba(original)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 1
    print(f"original_sha256={PREIMAGE_SHA256}")
    print(f"planned_sha256={hashlib.sha256(planned).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
