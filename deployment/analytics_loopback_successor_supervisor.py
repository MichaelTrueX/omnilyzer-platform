#!/usr/bin/env python3
"""File: deployment/analytics_loopback_successor_supervisor.py

Purpose: Privately supervise the existing Analytics 3141 RootlessKit forwarding
         while the signed Task014 UID991 executor performs bounded 3142
         candidates and journalled first or ordinary slot transactions.
Related: deployment/analytics_loopback_guard.py (existing verified RootlessKit
         API, container identity, and route primitives),
         deployment/analytics_route_journal.py (existing fsync journal),
         deployment/analytics_executor_service_config.py (root schema3/4 admission),
         deployment/analytics_dev_activation_inputs.py (uninstalled service
         drop-in and immutable Git source),
         deployment/systemd/rootless/omnilyzer-analytics-loopback.service,
         deployment/tests/test_analytics_loopback_guard.py.

Sections: root-selected immutable source import, exact live route invariants, initial
          signed blue restoration, unprivileged UID991 monitor and entrypoint.

SECURITY: Product-specific extension of the existing supervisor, not a new
listener or release authority. New process is not active by import or Git
merge. Owner-root must independently install its exact reviewed Git bytes,
the existing root-controlled executor config, the UID991 0700 journal,
and a reversible systemd override. Its only normal mutation is restoring
the ORIGINAL signed blue mapping after the old service's stop-time cleanup
in schema3 only. Schema4 is strictly observational, including after reboot.
Once established, only the independently OIDC+Cosign+owner-signed+replayed
UID991 executor may prepare or switch routes. The supervisor itself never
accepts HTTP, a release image or a user-selected address and never starts
a container, writes a database or silently removes a candidate route.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import signal
import stat
import sys
import time

_UID = 991
_ROOT = Path("/opt/omnilyzer/deployment/analytics-app-candidate")
_CONFIG = Path("/etc/omnilyzer/deployment/dev/analytics-executor.json")
_SUCCESSOR_SCOPE = "ANALYTICS_REVIEWED_SUPERVISOR_V2"
_PERIOD = 2.0
_ERROR = "TASK014_ANALYTICS_SUCCESSOR_SUPERVISOR_HOLD"


class SuccessorSupervisorUnavailable(Exception):
    """Fail closed without revealing route, credential, or customer details."""


class _Stop(Exception):
    """One ordinary systemd shutdown, with no route mutation."""


def _stop(_signal: int, _frame: object) -> None:
    """Allow PID1 to stop the monitoring process without deleting 3141."""
    raise _Stop()


def _select_source(raw: bytes) -> tuple[Path, str, bool]:
    """Select a fixed immutable path; the installed loader owns full admission."""
    def unique(pairs):
        result = {}
        for name, value in pairs:
            if name in result:
                raise ValueError("duplicate source selector")
            result[name] = value
        return result

    if type(raw) is not bytes or not 0 < len(raw) <= 4096:
        raise ValueError("invalid source selector size")
    config = json.loads(raw.decode("ascii"), object_pairs_hook=unique,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError))
    if type(config) is not dict:
        raise ValueError("invalid source selector")
    version = config.get("schema_version")
    commit = config.get("reviewed_installed_commit")
    if (type(version) is not int or version not in (3, 4)
            or type(commit) is not str
            or re.fullmatch(r"[0-9a-f]{40}", commit) is None
            or commit == "0" * 40):
        raise ValueError("unapproved source generation")
    ordinary = version == 4
    key = ("owner_authorized_ordinary_successor" if ordinary
           else "owner_authorized_first_successor")
    other = ("owner_authorized_first_successor" if ordinary
             else "owner_authorized_ordinary_successor")
    if config.get(key) is not True or other in config:
        raise ValueError("unapproved source authority")
    root = _ROOT.parent / ("analytics-app-release-" + commit) if ordinary else _ROOT
    return root, commit, ordinary


def _read_source_selection() -> tuple[Path, str, bool]:
    """Read only root-controlled selector bytes before importing product code."""
    for parent in reversed(_CONFIG.parents):
        meta = parent.lstat()
        if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0
                or meta.st_mode & 0o022):
            raise ValueError("untrusted selector ancestor")
    fd = os.open(_CONFIG, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode))
                != (0, _UID, 0o640) or not 0 < before.st_size <= 4096):
            raise ValueError("untrusted selector file")
        raw = bytearray()
        while len(raw) <= 4096:
            chunk = os.read(fd, 4097 - len(raw))
            if not chunk:
                break
            raw.extend(chunk)
        keys = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                "st_size", "st_mtime_ns", "st_ctime_ns")
        if (len(raw) != before.st_size
                or any(getattr(before, key) != getattr(after, key)
                       for after in (os.fstat(fd), _CONFIG.lstat()) for key in keys)):
            raise ValueError("changed source selector")
        return _select_source(bytes(raw))
    finally:
        os.close(fd)


def _root_approved_sources():
    """Import only the immutable root-selected modules after path checks.

    Python -I excludes the working directory and user PYTHONPATH. This
    Schema3 retains the fixed candidate; schema4 uses the SHA-named root from
    the root-owned configuration. The selected installed executor loader
    verifies all 26 source SHA hashes before the first route operation. No
    already imported product module may shadow that selected code.
    """
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (
        _UID, _UID, _UID, _UID
    ) or os.environ.get(_SUCCESSOR_SCOPE) != "1":
        raise ValueError("unreviewed supervisor principal")
    root, commit, ordinary = _read_source_selection()
    for directory in (
        Path("/opt"), Path("/opt/omnilyzer"),
        Path("/opt/omnilyzer/deployment"), root,
        root / "deployment",
    ):
        meta = directory.lstat()
        if (
            not stat.S_ISDIR(meta.st_mode)
            or meta.st_uid != 0 or meta.st_gid != 0
            or stat.S_IMODE(meta.st_mode) != 0o755
        ):
            raise ValueError("unreviewed installed code directory")
    if (str(root) in sys.path or len(sys.path) > 12
            or any(name in ("deployment", "release")
                   or name.startswith(("deployment.", "release.")) for name in sys.modules)):
        raise ValueError("unexpected Python module search authority")
    sys.path.insert(0, str(root))
    from deployment.analytics_executor_service_config import (
        load_analytics_executor_service_config,
    )
    from deployment.analytics_route_journal import (
        AnalyticsRouteJournal, ROUTE_JOURNAL_DIRECTORY,
    )
    from deployment import analytics_loopback_guard as guard

    source, identities = load_analytics_executor_service_config()
    if (
        type(source) is not dict
        or type(identities) is not dict
        or source.get("reviewed_installed_commit") != commit
        or identities.get("owner_authorized_ordinary_successor" if ordinary
                          else "owner_authorized_first_successor") is not True
        or ("owner_authorized_first_successor" if ordinary
            else "owner_authorized_ordinary_successor") in identities
        or type(identities.get("expected_workflow_sha")) is not str
        or len(identities["expected_workflow_sha"]) != 40
        or guard._UID != _UID
    ):
        raise ValueError("installed supervisor authority denied")
    journal = AnalyticsRouteJournal(
        ROUTE_JOURNAL_DIRECTORY, expected_uid=_UID, expected_gid=_UID,
    )
    # A missing, changed or foreign journal is not an empty authorized store.
    journal.read()
    return guard, journal, ordinary


def _route_spec(guard, port: int, ip: str) -> dict[str, object]:
    """Construct only exact loopback port forwarding with child port 3000."""
    if port not in (3141, 3142) or type(ip) is not str:
        raise ValueError("unapproved private port")
    return {
        "proto": "tcp4", "parentIP": "127.0.0.1",
        "parentPort": port, "childIP": ip, "childPort": 3000,
    }


def _snapshot(guard, journal, original_id: str, *, startup: bool = False,
              ordinary: bool = False) -> str:
    """Validate Canary and all allowed DURABLE journal transition phases.

    A RootlessKit operation may temporarily leave no 3141 port between the
    signed executor's DELETE and POST. Only the exact previous journal phase
    permits that transient. The supervisor never adopts a new release merely
    because a container is healthy, or makes a port change to reconcile it.
    """
    if type(startup) is not bool or type(ordinary) is not bool:
        raise ValueError("wrong supervisor caller")
    guard._rootless_info()
    if not ordinary:
        guard._container_state(original_id)
    rules = guard._raw_rules()
    if len(rules) not in (1, 2, 3):
        raise ValueError("unexpected RootlessKit rule count")
    if sum(r["spec"] == guard._CANARY for r in rules) != 1:
        raise ValueError("Canary routing changed")
    if any(r["spec"].get("parentIP") != "127.0.0.1"
           or r["spec"].get("proto") != "tcp4" for r in rules):
        raise ValueError("non-private route detected")
    record = journal.read()
    known = [guard._CANARY, guard._TARGET]
    actual = [r["spec"] for r in rules]
    def equals(*expected):
        """Check exact route multiset, not just port numbers."""
        return len(actual) == len(expected) and all(
            actual.count(spec) == expected.count(spec)
            for spec in expected
        )
    if ordinary:
        return _ordinary_snapshot(guard, record, equals)
    if record is None:
        if equals(*known):
            guard._http_ready("/readyz")
            guard._http_ready("/livez")
            return "blue"
        if startup and equals(guard._CANARY):
            return "restore_original_blue"
        raise ValueError("unexpected route without durable journal")
    if (
        record.get("previous_slot") != "blue"
        or record.get("previous_image") != guard._IMAGE
        or record.get("previous_container_id") != original_id
        or record.get("previous_ip") != guard._TARGET["childIP"]
        or record.get("next_slot") != "green"
        or record.get("next_image") == guard._IMAGE
    ):
        raise ValueError("journal not anchored to original signed writer")
    # Section: terminal, durable rollback is monitored independently of the
    # RETIRED green container. The existing journal reader already verifies
    # the canonical signed transition record; the original blue image, exact
    # container ID, private IP and Canary were checked above. A completed
    # restoration must remain healthy after the obsolete candidate is stopped.
    phase = record["phase"]
    if phase == "restored":
        if not equals(guard._CANARY, guard._TARGET):
            raise ValueError("restored original route mismatch")
        guard._http_ready("/readyz")
        guard._http_ready("/livez")
        return phase
    # All live/recovery phases still verify the expected green immutable OCI,
    # exact container identity and private IP before accepting a green route.
    next_ip = guard._verified_slot(
        "green", record["next_image"], record["next_container_id"],
    )
    if next_ip != record["next_ip"]:
        raise ValueError("journal candidate image/endpoint drifted")
    candidate = _route_spec(guard, 3142, next_ip)
    current = _route_spec(guard, 3141, next_ip)
    # These are the exact possible intermediate RootlessKit inventories in
    # the existing candidate+switch+durable rollback code. No other service
    # can introduce a new public route, arbitrary port or unknown container.
    allowed = {
        "prepared": (
            (guard._CANARY, guard._TARGET),
            (guard._CANARY, guard._TARGET, candidate),
        ),
        "candidate_ready": (
            (guard._CANARY, guard._TARGET, candidate),
            (guard._CANARY, candidate),
            (guard._CANARY, current, candidate),
            (guard._CANARY, current),
        ),
        "switched": ((guard._CANARY, current),),
        "rollback_pending": (
            (guard._CANARY, current),
            (guard._CANARY,),
            (guard._CANARY, guard._TARGET),
        ),
        "restored": ((guard._CANARY, guard._TARGET),),
    }
    if phase not in allowed or not any(equals(*set_) for set_ in allowed[phase]):
        raise ValueError("unreviewed route or crash phase")
    if phase in ("switched", "restored"):
        guard._http_ready("/readyz")
        guard._http_ready("/livez")
    return phase


def _ordinary_snapshot(guard, record, equals) -> str:
    """Monitor the validated journal's alternating slots; never restore a port.

    Terminal states need only the writer: the signed executor may have retired
    the dormant container. Transitional states still require both identities.
    This observes existing executor authority; it does not authorize a release.
    """
    if record is None or record["generation"] < 2:
        raise ValueError("ordinary supervisor requires durable successor journal")
    phase = record["phase"]
    if phase not in ("prepared", "candidate_ready", "switched", "rollback_pending", "restored"):
        raise ValueError("unreviewed ordinary phase")

    def endpoint(prefix):
        ip = guard._verified_slot(record[prefix + "_slot"], record[prefix + "_image"],
                                  record[prefix + "_container_id"])
        if ip != record[prefix + "_ip"]:
            raise ValueError("journal image/endpoint drifted")
        return ip

    if phase in ("switched", "restored"):
        ip = endpoint("next" if phase == "switched" else "previous")
        if not equals(guard._CANARY, _route_spec(guard, 3141, ip)):
            raise ValueError("terminal ordinary route mismatch")
        guard._http_ready("/readyz")
        guard._http_ready("/livez")
        return phase
    previous = _route_spec(guard, 3141, endpoint("previous"))
    next_ip = endpoint("next")
    candidate = _route_spec(guard, 3142, next_ip)
    current = _route_spec(guard, 3141, next_ip)
    allowed = {
        "prepared": ((guard._CANARY, previous), (guard._CANARY, previous, candidate)),
        "candidate_ready": ((guard._CANARY, previous, candidate),
                            (guard._CANARY, candidate), (guard._CANARY, current, candidate),
                            (guard._CANARY, current)),
        "rollback_pending": ((guard._CANARY, current), (guard._CANARY,),
                             (guard._CANARY, previous)),
    }
    if not any(equals(*routes) for routes in allowed[phase]):
        raise ValueError("unreviewed ordinary transition route")
    return phase


def _serve(guard, journal, *, ordinary: bool = False) -> None:
    """Maintain exactly one root-reviewed successor-capable UID991 supervisor.

    Initial startup may re-add only the original signed blue route after
    stopping the OLD unit, which calls its original ExecStopPost cleanup.
    This is the one independently approved maintenance interruption; all
    later green candidate and committed switch mutations belong strictly
    to the signed executor. On abnormal exit do not cleanup either port.
    """
    original_id = "" if ordinary else guard._identity()
    state = _snapshot(guard, journal, original_id, startup=True, ordinary=ordinary)
    if state == "restore_original_blue":
        # No journal, verified running immutable blue and exactly Canary.
        # An ambiguous POST acknowledgment remains a hard HOLD, not deletion.
        received = guard._api(
            guard._ROOTLESS, "POST", "/v1/ports", dict(guard._TARGET),
            status=201,
        )
        if (
            type(received) is not dict
            or type(received.get("id")) is not int
            or received.get("spec") != guard._TARGET
        ):
            raise ValueError("original blue restoration uncertain")
        if _snapshot(guard, journal, original_id) != "blue":
            raise ValueError("original blue restoration not confirmed")
    while True:
        time.sleep(_PERIOD)
        _snapshot(guard, journal, original_id, ordinary=ordinary)


def main() -> int:
    """Permit only explicit owner-installed service mode, no public commands."""
    if len(sys.argv) != 2 or sys.argv[1] != "--serve":
        return 2
    try:
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
        guard, journal, ordinary = _root_approved_sources()
        _serve(guard, journal, ordinary=ordinary)
    except _Stop:
        return 0
    except (KeyboardInterrupt, SystemExit, GeneratorExit):
        raise
    except Exception:
        sys.stderr.write(_ERROR + "\n")
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
