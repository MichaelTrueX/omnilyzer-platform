"""File: services/identity/ops/school_admin_dev_s03_phase_b_local.py
Purpose: Run the exact owner-attended Phase B test-school admission on DEV.
Related: school_admin_dev_s03_phase_b_sql.py and the existing S03 Phase A receipts.

Only the owner on truexdevelopment can record the synthetic declarations and
authorize this write. No credentials, full subjects or SQL are printed.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import stat
import sys
from types import ModuleType


# Section: Exact reviewed input bytes and root-owned local receipts.
HOST = "truexdevelopment"
INPUT = Path("/home/trusthansen/.local/share/m01-pilot-signed-6e063ed")
STATE = Path("/var/lib/sumlaude-school-admin-dev")
OPERATION = STATE / "phase-b-f89b967"
OWNER_ID = 1000
SCOPE_SHA = "7e96c9537b0471a0b191461010b943ac96f150051e61ddfe3b4bb1623bff28dd"
SIGNED_SHA = "6c771f583894fba3984be155fb827c508f1f1d7a5f344f6118d2f0113665b081"
TRANSPORT_SHA = "b95580210a09e10603559ea54366a263b10daf2b76d91cb19f3a49fef11fee09"
RENDERER_SHA = "6fabf1ec9b67dc6c96e5e1fec42de37894733b68cd0360b0b44a5df371d023f8"
TRANSPORT = Path("/root/s03_admin_dev_transport_resume.py")
EVIDENCE_SCOPE = "synthetic signed DEV identity only"
APPROVE = "GODKEND PHASE B"


class Hold(RuntimeError):
    """A stable message intended for the terminal, with no protected values."""


def need(condition, message):
    """Fail closed with a fixed diagnostic."""
    if not condition:
        raise Hold(message)


def digest(data):
    """Return the SHA-256 of the exact bytes under review."""
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    """Serialize protected receipts deterministically."""
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def directory(path, uid):
    """Verify the pre-existing private directory without taking ownership."""
    info = path.lstat()
    need(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700
         and info.st_uid == uid, "Unexpected Phase B directory custody")


def checked_file(path, uid, mode, maximum, expected=None):
    """Read regular, owner-bound bytes through one non-following descriptor."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= maximum,
             "Unexpected Phase B file custody")
        data = stream.read(maximum + 1)
    need(0 < len(data) <= maximum and (expected is None or digest(data) == expected),
         "Protected input checksum differs")
    return data


def source_module(path, source, name):
    """Execute only the same immutable source bytes that passed their pin."""
    loaded = ModuleType(name)
    loaded.__file__ = str(path)
    exec(compile(source, str(path), "exec"), vars(loaded))
    return loaded


def load_context(renderer_path):
    """Bind installed Phase A code, signed subjects, exact scope and renderer."""
    directory(INPUT, OWNER_ID)
    directory(STATE, 0)
    transport = source_module(TRANSPORT, checked_file(TRANSPORT, 0, 0o700, 131072, TRANSPORT_SHA),
                              "m01_s03_bound_transport")
    phase_b = source_module(renderer_path,
                            checked_file(renderer_path, OWNER_ID, 0o400, 65536, RENDERER_SHA),
                            "m01_s03_bound_renderer")
    scope = json.loads(checked_file(INPUT / "s03-phase-b-scope.json", OWNER_ID, 0o600, 16384, SCOPE_SHA))
    signed = json.loads(checked_file(INPUT / "signed-subjects.json", OWNER_ID, 0o600, 16384, SIGNED_SHA))
    need(scope["signed_identity_evidence"]["receipt_sha256"] == SIGNED_SHA
         and scope["school"]["id"] == phase_b.ORG and scope["programme"]["id"] == phase_b.PROGRAM
         and scope["proposed_max_hours_from_admission"] == 24 and scope["negative_principal"] == "unbound",
         "Approved school scope or expiry differs")
    need(signed["client"] == "sumlaude-school-admin-dev" and signed["scope"] == EVIDENCE_SCOPE
         and len(signed["principals"]) == 3
         and all(row["issuer"] == phase_b.ISSUER for row in signed["principals"]),
         "Protected issuer or input scope differs")
    subjects = {row["role"]:row["subject"] for row in signed["principals"]}
    need(set(subjects) == set(phase_b.ACTORS) | {"unbound"}
         and len(set(subjects.values())) == 3, "Expected three distinct signed identities")
    return transport, phase_b, scope, subjects


def target(transport, scope):
    """Bind the live local target before running any SQL."""
    declared = scope["target"]
    need(declared["container_id"] == transport.INTERRUPTED_ID and declared["container"] == transport.NEW
         and declared["host"] == HOST and declared["environment_sha256"] == transport.IDENTITY_SHA
         and declared["database"] == "sumlaude_learning", "Unexpected target selection")
    for name, value in (("resume-attempt-consumed", TRANSPORT_SHA), ("resume-verified", TRANSPORT_SHA),
                        ("sql-attempt", transport.PRIOR_APPROVAL), ("verified", transport.PRIOR_APPROVAL)):
        need(checked_file(STATE / name, 0, 0o600, 128) == (value + "\n").encode(),
             "Prior Phase A receipt differs")
    need(not os.path.lexists(STATE / "recovered") and
         transport.receipt_id(transport.PRIOR_APPROVAL) == transport.INTERRUPTED_ID,
         "Prior Phase A target receipt differs")
    info = transport.inspect(transport.INTERRUPTED_ID)
    old = transport.inspect(transport.OLD_ID)
    need(info["Id"] == transport.INTERRUPTED_ID and info["Name"] == "/" + transport.NEW
         and info["Image"] == transport.IMAGE and info["State"]["Running"]
         and info["HostConfig"]["NetworkMode"] == "none" and not info["HostConfig"].get("PortBindings")
         and info["HostConfig"]["RestartPolicy"]["Name"] in ("no", "")
         and not old["State"]["Running"], "Existing isolated S03 container changed")
    mounts = [mount for mount in info["Mounts"] if mount.get("Destination") == "/var/lib/postgresql/data"]
    need(len(mounts) == 1 and mounts[0].get("Name") == transport.VOLUME
         and transport.volume_ids() == {transport.OLD_ID, transport.INTERRUPTED_ID},
         "Unexpected S03 data volume or consumer")
    return transport.INTERRUPTED_ID


def preflight(transport, scope):
    """Run the reviewed unbound baseline check in one read-only transaction."""
    need(not os.path.lexists(OPERATION), "Phase B attempt already recorded. Do not replay")
    ident = target(transport, scope)
    transport.check_replacement(ident)
    transport.check_socket(ident)
    need(transport.schema_sha(ident) == transport.SCHEMA_SHA, "Installed S03 schema differs")
    sql = ("BEGIN READ ONLY;\nSET LOCAL statement_timeout='15s';\n"
           + transport.state_sql("provisioned")
           + "\nSELECT 'M01_PHASE_B_LOCAL_PREFLIGHT_PASS';\nROLLBACK;\n")
    need(transport.pg(ident, sql) == "M01_PHASE_B_LOCAL_PREFLIGHT_PASS",
         "Live Phase A baseline did not pass")
    return ident


def confirm():
    """Capture an actual, tightly scoped, attended synthetic declaration decision."""
    with (open("/dev/tty", "w", encoding="utf-8", buffering=1) as console,
          open("/dev/tty", "r", encoding="utf-8") as answer):
        console.write("Jeg erklærer de syntetiske testprofiler forfatter og reviewer som 18+ og\n"
                      "godkender højst 24 timers adgang til QA ONLY school A / QA ONLY program A.\n"
                      "Den tredje profil forbliver uden adgang. Kun i et eksklusivt vindue uden andre\n"
                      "S03 DBA-skrivninger. Skriv GODKEND PHASE B for at bekræfte: ")
        console.flush()
        ready, _, _ = select.select([answer], [], [], 120)
        need(ready, "Owner confirmation timed out before any write")
        response = answer.readline(128).strip()
    need(response == APPROVE, "Owner declaration and approval were not entered")
    return datetime.now(timezone.utc).isoformat()


def declaration_evidence(when, subjects, phase_b):
    """Bind the owner's real confirmation event to each separately verified subject."""
    declarations = {}
    evidence = {}
    for role in phase_b.ACTORS:
        record = {"test_declaration": "18+ synthetic profile, no real person",
                  "declared_at": when, "principal_role": role, "subject": subjects[role],
                  "issuer": phase_b.ISSUER, "scope_sha256": SCOPE_SHA, "signed_receipt_sha256": SIGNED_SHA}
        declarations[role] = {"declared_at": when, "evidence_sha256": digest(canonical(record))}
        evidence[role] = record
    return declarations, evidence


def readback(transport, phase_b, ident, subjects, declarations):
    """Check the actual committed rows, specific subjects and scopes without printing them."""
    predicates = []
    for role, (actor, membership, link) in phase_b.ACTORS.items():
        when, ref = phase_b.declaration_record(declarations[role])
        val = phase_b.literal
        predicates.append(
            f"EXISTS(SELECT 1 FROM sumlaude_private.school_admin_identity_links l "
            f"JOIN public.valoria_memberships m ON m.user_id=l.actor WHERE l.id='{link}' "
            f"AND l.actor={actor} AND l.issuer='{phase_b.ISSUER}' AND l.subject={val(subjects[role])} "
            f"AND l.adult_status='declared_adult' AND l.adult_declared_at={val(when)}::timestamptz "
            f"AND l.evidence_ref={val(ref)} AND l.revoked_at IS NULL "
            "AND l.expires_at>clock_timestamp() AND l.expires_at<=l.created_at+interval '24 hours' "
            f"AND m.id='{membership}' AND m.organization_id='{phase_b.ORG}' "
            "AND m.role='organization_admin' AND m.status='active')"
        )
    joined = "\n AND ".join(predicates)
    sql = ("BEGIN READ ONLY;\nSET LOCAL statement_timeout='15s';\n"
           "SET LOCAL log_statement='none';\nSET LOCAL log_min_error_statement='panic';\n"
           "SET LOCAL log_min_messages='panic';\nSET LOCAL log_parameter_max_length=0;\n"
           "SET LOCAL log_parameter_max_length_on_error=0;\nSET LOCAL standard_conforming_strings=on;\n"
           + phase_b.inventory_sql() + f"""
SELECT CASE WHEN {joined}
 AND NOT EXISTS(SELECT 1 FROM sumlaude_private.school_admin_identity_links
    WHERE subject={phase_b.literal(subjects["unbound"])})
 AND EXISTS(SELECT 1 FROM public.valoria_programs WHERE id='{phase_b.PROGRAM}'
    AND organization_id='{phase_b.ORG}' AND status='active')
 THEN 'M01_PHASE_B_SCOPED_READBACK_PASS' ELSE 'M01_PHASE_B_READBACK_HOLD' END;
ROLLBACK;
""")
    need(transport.pg(ident, sql) == "M01_PHASE_B_SCOPED_READBACK_PASS",
         "Phase B readback differs; preserve the attempt for DBA reconciliation")


def apply(transport, phase_b, scope, subjects):
    """Hold the operation lock, require the owner's answer, and submit once."""
    preflight(transport, scope)
    print("M01_PHASE_B_LOCAL_PREFLIGHT_PASS", flush=True)
    when = confirm()
    ident = preflight(transport, scope)
    declarations, source = declaration_evidence(when, subjects, phase_b)
    statement = phase_b.transaction(transport, transport.IDENTITY_SHA, subjects, declarations)
    transport.directory(OPERATION, 0o700)
    transport.durable(OPERATION / "owner-declaration.json", canonical({
        "approved_at": when, "synthetic_declarations": source, "scope_sha256": SCOPE_SHA,
        "signed_receipt_sha256": SIGNED_SHA,
        "sql_sha256": digest(statement.encode()), "target": ident,
    }))
    transport.durable(OPERATION / "sql-attempt", (digest(statement.encode()) + "\n").encode())
    try:
        need(transport.pg(ident, statement) == "M01_PHASE_B_SCOPED_BINDING_COMMIT",
             "SQL outcome needs protected DBA reconciliation")
        readback(transport, phase_b, ident, subjects, declarations)
        receipt = canonical({"scope_sha256": SCOPE_SHA, "signed_receipt_sha256": SIGNED_SHA,
                             "declarations": 2, "negative_unbound": True,
                             "sql_sha256": digest(statement.encode()), "target":ident})
        transport.durable(OPERATION / "verified.json", receipt)
    except Exception:
        raise Hold("Phase B attempt recorded. Verify the live result before any retry") from None
    print("M01_PHASE_B_ADMISSIONS_VERIFIED bound=2 unbound=1")
    print("phase_b_receipt_sha256=" + digest(receipt))


def main():
    """Allow only the separate read-only and attended root modes."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preflight", "apply"))
    parser.add_argument("renderer", type=Path)
    args = parser.parse_args()
    try:
        need(os.geteuid() == 0 and sys.flags.isolated and sys.flags.dont_write_bytecode
             and socket.gethostname().split(".")[0] == HOST, "Requires the isolated local root operator")
        os.umask(0o077)
        transport, phase_b, scope, subjects = load_context(args.renderer)
        with transport.exclusive_resume(TRANSPORT_SHA):
            if args.mode == "preflight":
                preflight(transport, scope)
                print("M01_PHASE_B_LOCAL_PREFLIGHT_PASS")
            else:
                apply(transport, phase_b, scope, subjects)
    except Hold as error:
        print("M01_PHASE_B_HOLD: " + str(error), file=sys.stderr)
        return 1
    except Exception as error:
        reason = str(error)
        if not re_safe(reason):
            reason = type(error).__name__
        print("M01_PHASE_B_HOLD: " + reason, file=sys.stderr)
        return 1
    return 0


def re_safe(reason):
    """Recognize only the existing transport's uppercase fixed reason codes."""
    return reason.isascii() and reason.replace("_", "").isalnum() and reason == reason.upper()


if __name__ == "__main__":
    raise SystemExit(main())
