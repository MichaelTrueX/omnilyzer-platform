#!/usr/bin/python3 -I
"""File: /usr/local/libexec/omnilyzer-m05-legacy-recovery-cutover-cfc.py
Purpose: Single-use fail-closed DEV source recovery switch to approved
         baa5 source only after root-attested legacy0.16.0 OAT certificate.
Related: PR316 baa5e1ded66343fd1c2a257771e1e76bd5a86897, Issue #281,
         deployment/analytics_executor_service_config.py, Task014 broker/socket.
Sections: fixed historical and boot inputs; source verification; rollback backup; atomic install;
          service cutover; automatic rollback and durable one-use receipt.
Does not deploy a container, bypass Task014 OIDC/signature checks, change
Nginx Compose, mutate Docker/Postgres or authorize PROD.
Source-only DRAFT, not independently approved or installed for root use.
The boot mode additionally binds the shared and product workflow authorities
to exact reviewed main0a11. It requires separate owner authority for that
rotation and never dispatches a workflow itself.
The separate Docker29 action admits only failed run47496526299 and needs
new exact-source/owner authority. It archives pending intent without changing
replay, performs no Docker operation, and rolls back to quiesced old source.
"""
from __future__ import annotations

import hashlib
import http.client
import sqlite3
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

# Section: immutable source; historical four-file or explicit boot five-file plan.
SHA = "baa5e1ded66343fd1c2a257771e1e76bd5a86897"
SOURCE = Path("/opt/omnilyzer/deployment/analytics-app-release-" + SHA)
OPERATOR = Path("/usr/local/libexec/omnilyzer-m05-legacy-recovery-cutover-cfc.py")
REVIEW = Path("/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-recovery-cutover-baa5-20261205/payload")
JOURNAL = Path("/opt/omnilyzer/deployment/.m05-ordinary-cutover-" + SHA)
OLD_ROOT = "/opt/omnilyzer/deployment/analytics-app-release-330f3255f0067b9ddbe30d50466830bd71a55a11"
NEW_ROOT = str(SOURCE)
PLAN = (
    ("/etc/omnilyzer/deployment/broker/analytics.json",
     "c818558e626ca871945519cbb2299180749badc1b051dd206c44d1b0b5af6980", 0o640, 990),
    ("/etc/omnilyzer/deployment/dev/analytics-executor.json",
     "c818558e626ca871945519cbb2299180749badc1b051dd206c44d1b0b5af6980", 0o640, 991),
    ("/etc/systemd/system/omnilyzer-deployment-broker.service.d/analytics-v2-source.conf",
     "329a545dad0d4224adf9c073ddc7c3693a08bdef129a694576d8017cb6c77fe7", 0o644, 0),
    ("/etc/systemd/system/omnilyzer-deployment-analytics-executor.service.d/analytics-v2-source.conf",
     "b41e7816b650e55c9193404760216e94810882c080cb1b29f72d0759b5750fac", 0o644, 0),
)
BROKER = "omnilyzer-deployment-broker.service"
EXECUTOR = "omnilyzer-deployment-analytics-executor.service"
SOCKET = "omnilyzer-deployment-analytics-executor.socket"
ERROR = "M05_CFC_LEGACY_RECOVERY_CUTOVER_HOLD"
BOOT_CUSTODY = Path('/var/lib/omnilyzer/deployment/.m05-dev-boot-baseline-20261205')
BOOT_RECEIPT_SHA = 'd380d0b2d79cb648908b961b21a04271f05835841a53f27e00dd93e5a66c71ac'
BOOT_SUPERVISOR = Path('/opt/omnilyzer/deployment/analytics-loopback/analytics_loopback_successor_supervisor.py')
BOOT_SUPERVISOR_SHA = '5beeb389202fdca0ecefb445ae3bbec0af1f951c077651666ff24bad87ee5495'
BOOT_WORKFLOW = '0a11c9475c94a819cd6b9464dc9b25075fb9d68d'
BOOT_REVIEW = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-recovery-cutover-boot-baa5-20261205/payload')
CORE_BROKER_CONFIG = '/etc/omnilyzer/deployment/broker/dev.json'
CORE_BROKER_OLD_SHA = '95b9411fb5bc5e3a17d393b45b78271d7e9bf1ca95c423f87999e5535061b1d1'
# One explicit source+workflow transaction after the accepted boot recovery.
# The historical four-file/630 workflow path remains unchanged.
BOOT_PLAN = (
    (PLAN[0][0], '33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a', 0o640, 990),
    (PLAN[1][0], '33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a', 0o640, 991),
    PLAN[2], PLAN[3],
    (CORE_BROKER_CONFIG, '6c690182f845edb7372ca555530dd5e49c27e13a8b338907740ea68ad5eb08a6', 0o640, 990),
)


# Section: require exact now-confirmed 330f protected config preimage bytes.
# No pre-rebind hashes from the d4a generation may be used.
ORIGINAL_SOURCE = "330f3255f0067b9ddbe30d50466830bd71a55a11"
EXPECTED_OLD = {
    "/etc/omnilyzer/deployment/broker/analytics.json":
        "de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc",
    "/etc/omnilyzer/deployment/dev/analytics-executor.json":
        "de054fbc2f54c35835ed53d91aa2caa5da965d4a619db3e9f6c909c94598d4cc",
    "/etc/systemd/system/omnilyzer-deployment-broker.service.d/analytics-v2-source.conf":
        "43bcd3234c8428cedd5d4bda06db3a0b4144c1275ca2121230046affe4f89342",
    "/etc/systemd/system/omnilyzer-deployment-analytics-executor.service.d/analytics-v2-source.conf":
        "fa635a6d8321cf202487aca19abafaf20f62af38f9f9fb5d55892b7b82511ea6",
}

# Section: descriptor-based reads, untrusted review artifact hash validation.
def checked_read(path: Path, *, uid: int, gid: int, mode: int, maximum: int = 16384) -> bytes:
    """Read exact regular single-link file, deny symlinks and mutable content."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        a = os.fstat(fd)
        if (
            not stat.S_ISREG(a.st_mode) or a.st_nlink != 1
            or (a.st_uid, a.st_gid, stat.S_IMODE(a.st_mode)) != (uid, gid, mode)
            or not 0 < a.st_size <= maximum
        ):
            raise ValueError("untrusted file metadata")
        data = bytearray()
        while len(data) <= maximum:
            chunk = os.read(fd, 32768)
            if not chunk:
                break
            data.extend(chunk)
        b = os.fstat(fd)
        keys = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                "st_size", "st_mtime_ns", "st_ctime_ns")
        if len(data) != a.st_size or any(getattr(a, x) != getattr(b, x) for x in keys):
            raise ValueError("unstable file")
        return bytes(data)
    finally:
        os.close(fd)


def parent_trusted(path: Path) -> None:
    """Require root-owned, non-group-writable, nonsymlink destination ancestors."""
    p = Path("/")
    for piece in path.parts[1:-1]:
        p /= piece
        x = p.lstat()
        if not stat.S_ISDIR(x.st_mode) or x.st_uid != 0 or (x.st_mode & 0o022):
            raise ValueError("untrusted destination ancestor")


def sha(raw: bytes) -> str:
    """Return SHA256 hex digest."""
    return hashlib.sha256(raw).hexdigest()


def unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON properties."""
    result: dict[str, object] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("duplicate JSON key")
        result[name] = value
    return result


def load_json(raw: bytes) -> dict[str, object]:
    """Read strict JSON object with no duplicate or nonfinite values."""
    result = json.loads(raw.decode("ascii"), object_pairs_hook=unique_pairs,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError))
    if type(result) is not dict:
        raise ValueError("invalid configuration")
    return result


def verify_shared_workflow_delta(old: bytes, new: bytes) -> None:
    """After exact raw SHA admission, preserve every shared C32H field."""
    cfg, desired = load_json(old), load_json(new)
    if (set(cfg) != set(desired)
            or {key for key in cfg if cfg[key] != desired[key]} != {'expected_workflow_sha'}
            or cfg.get('expected_workflow_sha') != '630db1ae5a05a691493764637e066e487f52f599'
            or desired.get('expected_workflow_sha') != BOOT_WORKFLOW):
        raise ValueError('unapproved shared broker workflow delta')


# Section: verify all source hash claims against installed SHA root.
def verify_source_and_inputs(*, recovered_boot: bool = False) -> tuple[tuple[Path, bytes, bytes, int, int], ...]:
    """Reject a changed signed-source selection, review input or preexisting slot."""
    parent_trusted(SOURCE / "deployment/analytics_executor.py")
    st = SOURCE.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_gid != 0 or stat.S_IMODE(st.st_mode) != 0o755:
        raise ValueError("untrusted installed source")
    if type(recovered_boot) is not bool:
        raise ValueError('invalid source/workflow selection')
    originals = []
    for dest_str, expected, mode, gid in (BOOT_PLAN if recovered_boot else PLAN):
        dest = Path(dest_str)
        parent_trusted(dest)
        review_path = (BOOT_REVIEW if recovered_boot else REVIEW) / dest_str.lstrip("/")
        new = checked_read(review_path, uid=1005, gid=1005, mode=0o400)
        if sha(new) != expected:
            raise ValueError("review artifact hash mismatched")
        old = checked_read(dest, uid=0, gid=gid, mode=mode)
        if sha(old) != (CORE_BROKER_OLD_SHA if dest_str == CORE_BROKER_CONFIG else EXPECTED_OLD[dest_str]):
            raise ValueError("existing protected predecessor bytes changed")
        if dest_str == CORE_BROKER_CONFIG:
            if not recovered_boot:
                raise ValueError('unapproved shared broker workflow delta')
            verify_shared_workflow_delta(old, new)
            originals.append((dest, old, new, mode, gid))
            continue
        if dest_str.endswith(".json"):
            cfg = load_json(old)
            if (
                cfg.get("product_id") != "analytics" or cfg.get("stage") != "dev"
                or type(cfg.get("schema_version")) is not int
                or cfg["schema_version"] != 4
                or cfg.get("reviewed_installed_commit") != ORIGINAL_SOURCE
                or cfg.get("owner_authorized_ordinary_successor") is not True
                or cfg.get('expected_workflow_sha') != '630db1ae5a05a691493764637e066e487f52f599'
            ):
                raise ValueError("untrusted existing source config generation")
            desired = load_json(new)
            if (
                set(desired) != set(cfg)
                or {key for key in desired if cfg.get(key) != desired[key]}
                    != ({"reviewed_installed_commit", "source_sha256", "expected_workflow_sha"}
                        if recovered_boot else {"reviewed_installed_commit", "source_sha256"})
                or set(desired.get("source_sha256", {}))
                    != set(cfg["source_sha256"])
                or any(
                    (desired["source_sha256"][name] != cfg["source_sha256"][name])
                    != (name in (
                        "deployment/analytics_executor.py",
                        "deployment/analytics_route_journal.py",
                    ))
                    for name in cfg["source_sha256"]
                )
            ):
                raise ValueError("config changed unrelated trust controls")
            if (
                desired.get("product_id") != "analytics"
                or desired.get("stage") != "dev"
                or desired.get("schema_version") != 4
                or desired.get("reviewed_installed_commit") != SHA
                or desired.get("owner_authorized_ordinary_successor") is not True
                or desired.get("expected_workflow_sha") != (BOOT_WORKFLOW if recovered_boot
                    else "630db1ae5a05a691493764637e066e487f52f599")
            ):
                raise ValueError("unapproved generation4 config")
            # Every advertised source byte must match the immutable installed root.
            entries = desired.get("source_sha256")
            if type(entries) is not dict or len(entries) != 26:
                raise ValueError("wrong source inventory")
            for relative, expected_hash in entries.items():
                if (
                    type(relative) is not str
                    or (
                        not relative.startswith("deployment/")
                        and relative != "release/analytics_owner_source_selection.py"
                    )
                    or ".." in relative.split("/")
                    or relative.startswith("/")
                    or "//" in relative
                    or "\x00" in relative
                ):
                    raise ValueError("unsafe source member")
                blob = checked_read(SOURCE / relative, uid=0, gid=0, mode=0o644, maximum=1_048_576)
                if sha(blob) != expected_hash:
                    raise ValueError("source hash mismatch")
        else:
            if new != old.replace(OLD_ROOT.encode(), NEW_ROOT.encode()):
                raise ValueError("unexpected current drop-in or new override")
            if old.count(OLD_ROOT.encode()) != 1:
                raise ValueError("unexpected current working directory")
        originals.append((dest, old, new, mode, gid))
    if originals[0][2] != originals[1][2]:
        raise ValueError("broker and executor generation disagree")
    return tuple(originals)


# Section: fail-closed historical completion, root continuity and source closure.
LEGACY_SHA = "73071f42dffcce2dc7eaa2cf494335b6cc7e85eb7346c074529065f4fb079004"
LEGACY_RUN = 43838827603
FAILED_RUN = 44890393889
LEGACY_IMAGE = ("oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:"
                "a0ce1e63dd379c939a2e558b04307b129fa79128da1362"
                "caa90d963d8bb3f6a1")
LEGACY_CONTAINER = "c160029c449cbdf37f35515dd25e5e2235cdeb08f3eebe6525fee17d2d839432"
LEGACY_FINAL_RECEIPT_SHA = "e1efe4109156c6c0116a806dc287f7edbd6e828973db77f2fe4f6d2ceaa5d341"
LEGACY_FINAL_RECEIPT = Path(
    "/var/lib/omnilyzer/deployment/.m05-analytics016-final-release-43838827603.json"
)
OAT = Path("/var/lib/omnilyzer/deployment/.m05-analytics016-43838827603-recovery-oat")
ROUTE = Path("/var/lib/omnilyzer/deployment/analytics-route/transaction.json")
CERT = Path("/var/lib/omnilyzer/deployment/analytics-route/executions/legacy-completion-" + LEGACY_SHA + ".json")
REPLAY = Path("/var/lib/omnilyzer/deployment/authority/replay.sqlite3")
MANIFEST = Path(
    "/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-source-stage-baa5-20261205/manifest.json"
)
MANIFEST_SHA = "5d26b33b72858c05a184f71bc6af0a1c37a77fbf09b41453866ea5af20c6904a"
BASE_SHA = "330f3255f0067b9ddbe30d50466830bd71a55a11"


def stable_legacy_state() -> None:
    """Do not start anything when a root-attested maintenance receipt is absent."""
    if sha(checked_read(
        LEGACY_FINAL_RECEIPT, uid=0, gid=0, mode=0o600, maximum=65536,
    )) != LEGACY_FINAL_RECEIPT_SHA:
        raise ValueError("root final release receipt changed")
    original = load_json(checked_read(ROUTE, uid=991, gid=991, mode=0o600))
    if (
        original.get("generation") != 2
        or original.get("phase") != "switched"
        or original.get("next_slot") != "green"
        or original.get("request_sha256") != LEGACY_SHA
        or original.get("next_image") != LEGACY_IMAGE
        or original.get("next_container_id") != LEGACY_CONTAINER
    ):
        raise ValueError("unexpected current signed active route")

    if sha(checked_read(MANIFEST, uid=1005, gid=1005, mode=0o400)) != MANIFEST_SHA:
        raise ValueError("unreviewed source inventory")
    manifest = load_json(checked_read(MANIFEST, uid=1005, gid=1005, mode=0o400))
    if (manifest.get("baseline_commit") != BASE_SHA
            or manifest.get("target_commit") != SHA
            or type(manifest.get("baseline_files_sha256")) is not dict
            or len(manifest["baseline_files_sha256"]) != 76
            or type(manifest.get("replacement_sha256")) is not dict
            or set(manifest["replacement_sha256"]) != {
                "deployment/analytics_executor.py",
                "deployment/analytics_route_journal.py",
            }):
        raise ValueError("unreviewed source file inventory")
    expected = {**manifest["baseline_files_sha256"], **manifest["replacement_sha256"]}
    names = set()
    for directory, foldernames, filenames in os.walk(SOURCE, followlinks=False):
        for folder in foldernames:
            info = (Path(directory)/folder).lstat()
            if (not stat.S_ISDIR(info.st_mode)
                    or (info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)) !=
                    (0,0,0o755)):
                raise ValueError("unexpected source subdirectory")
        for name in filenames:
            path = Path(directory)/name
            member = path.relative_to(SOURCE).as_posix()
            if member not in expected:
                raise ValueError("unknown installed source member")
            blob = checked_read(path, uid=0, gid=0, mode=0o644, maximum=1_048_576)
            if sha(blob) != expected[member]:
                raise ValueError("immutable source member SHA mismatch")
            names.add(member)
    if names != set(expected):
        raise ValueError("installed source member count or paths differ")

    statdir = OAT.lstat()
    if (not stat.S_ISDIR(statdir.st_mode)
            or (statdir.st_uid,statdir.st_gid,stat.S_IMODE(statdir.st_mode)) !=
            (0,0,0o700)
            or set(os.listdir(OAT)) != {
                "before.json", "restored015.json", "returned016.json", "result.json",
            }):
        raise ValueError("unreviewed root OAT receipt directory")
    originals = {
        name:checked_read(OAT/name,uid=0,gid=0,mode=0o600,maximum=1_048_576)
        for name in ("before.json","restored015.json","returned016.json","result.json")
    }
    docs = {name:load_json(data) for name,data in originals.items()}
    before = docs["before.json"]["route"]["journal"]
    restored = docs["restored015.json"]["journal"]
    returned = docs["returned016.json"]["journal"]
    result = docs["result.json"]
    if (
        before.get("generation") != 1 or before.get("phase") != "switched"
        or restored.get("generation") != 1 or restored.get("phase") != "restored"
        or returned != original
        or returned.get("generation") != 2 or returned.get("phase") != "switched"
        or any(x.get("request_sha256") != LEGACY_SHA for x in (before,restored,returned))
        or not all(type(result.get(k)) is bool and result[k] is True
                   for k in ("pass","replay_unchanged","database_unchanged"))
    ):
        raise ValueError("historical maintenance OAT mismatch")

    # This is an owner-root 0440 bridge, not UID991-mintable evidence or a
    # new Token/Task014 approval. Its pure parser is in the SHA-checked cfc
    # journal module, imported only AFTER verifying the entire source tree.
    # Never allow an inherited user path to select deployment modules.
    # The reviewed root source directory and all 76 source file digests
    # were checked above, before this first import from that generation.
    if "deployment" in sys.modules:
        module = sys.modules["deployment"]
        pkg_path = getattr(module, "__file__", "")
        if (type(pkg_path) is not str
                or not pkg_path.startswith(str(SOURCE) + "/deployment/")):
            raise ValueError("unexpected deployment module loaded before pinning")
    else:
        sys.path.insert(0, str(SOURCE))
    from deployment.analytics_route_journal import verify_root_legacy_certificate
    from deployment.policy import canonical_bytes
    st = CERT.lstat()
    if (
        not stat.S_ISREG(st.st_mode)
        or (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_nlink) != (0,991,0o440,1)
    ):
        raise ValueError("historical certificate missing or untrusted")
    raw = checked_read(CERT, uid=0, gid=991, mode=0o440, maximum=1250)
    cert = verify_root_legacy_certificate(
        raw, intent=original, file_uid=0,file_gid=991,
        file_mode=0o440,file_nlink=1,
    )
    if (
        cert["current_journal_sha256"] != sha(canonical_bytes(original))
        or cert["final_release_receipt_sha256"] != LEGACY_FINAL_RECEIPT_SHA
        or any(cert["oat_" + key + "_sha256"] != sha(originals[name])
               for key,name in (("before","before.json"),
                                ("restored","restored015.json"),
                                ("returned","returned016.json"),
                                ("result","result.json")))
    ):
        raise ValueError("root legacy certificate does not bind original signed OAT")

    if any(os.path.lexists(str(REPLAY)+suffix) for suffix in ("-wal","-shm")):
        raise ValueError("live replay WAL is unsafe for immutable snapshot")
    conn = sqlite3.connect(REPLAY.as_uri()+"?mode=ro&immutable=1",uri=True)
    try:
        conn.execute("PRAGMA query_only=ON")
        a=conn.execute(
            "SELECT status FROM consumptions WHERE github_run_id=? AND github_run_attempt=1",
            (LEGACY_RUN,),
        ).fetchmany(2)
        b=conn.execute(
            "SELECT status FROM consumptions WHERE github_run_id=? AND github_run_attempt=1",
            (FAILED_RUN,),
        ).fetchmany(2)
        if a not in ([],[("finished",)]) or b != [("consumed",)]:
            raise ValueError("replay status changed or failed run reused")
    finally:
        conn.close()
    verify_actual_uid991_signed_0160_route()


def verify_actual_uid991_signed_0160_route() -> None:
    """Read-only independent RootlessKit OCI/container and route verification.

    A healthy HTTP endpoint and a signed journal are NOT sufficient: the
    existing private UID991 Docker/RootlessKit route must actually show
    signed0.16.0 digest and the exact original green container.
    """
    script = (
        "import sys;sys.path.insert(0," + repr(str(SOURCE)) + ");"
        "from deployment.analytics_route_journal import AnalyticsRouteJournal;"
        "from deployment.analytics_active_state_review import inspect_committed_analytics_route;"
        "journal=AnalyticsRouteJournal();"
        "state=inspect_committed_analytics_route("
        "journal=journal,reviewed_image=" + repr(LEGACY_IMAGE) + ","
        "reviewed_slot='green',reviewed_container_id="
        + repr(LEGACY_CONTAINER) + ",reviewed_request_sha256="
        + repr(LEGACY_SHA) + ");"
        "assert state.active_slot=='green';"
        "assert state.active_image==" + repr(LEGACY_IMAGE) + ";"
        "assert state.active_container_id==" + repr(LEGACY_CONTAINER) + ";"
        "print('M05_SIGNED_0160_ROOTLESS_ROUTE_VERIFIED')"
    )
    result = subprocess.run(
        ("/usr/bin/setpriv","--reuid","991","--regid","991",
         "--groups","992","--no-new-privs",
         "/opt/omnilyzer/deployment/venv/bin/python","-I","-B","-c",script),
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","HOME":"/nonexistent",
             "ANALYTICS_REVIEWED_SUPERVISOR_V2":"1"},
        check=False,capture_output=True,text=True,timeout=35,
        stdin=subprocess.DEVNULL,
    )
    if (
        result.returncode != 0
        or result.stdout.strip() != "M05_SIGNED_0160_ROOTLESS_ROUTE_VERIFIED"
    ):
        raise ValueError("UID991 live signed OCI route verification failed")


def existing_failed_executor_boundary() -> None:
    """The known incident is a failed socket: never assume it is healthy."""
    def show(unit: str, prop: str) -> str:
        result=subprocess.run(
            ("/usr/bin/systemctl","show",unit,"-p",prop,"--value"),
            check=True,timeout=10,capture_output=True,text=True,
        )
        return result.stdout.strip()
    if (
        not active(BROKER)
        or not active("omnilyzer-analytics-loopback.service")
        or active(SOCKET)
        or active(EXECUTOR)
        or show(SOCKET,"ActiveState") != "failed"
        or show(SOCKET,"Result") != "service-start-limit-hit"
        or show(EXECUTOR,"ActiveState") != "failed"
        or show(EXECUTOR,"Result") != "exit-code"
    ):
        raise ValueError("incident state unexpectedly changed; do not switch")


def recovered_boot_executor_boundary() -> None:
    """Admit only the separately authorized and root-receipted boot baseline.

    This is not a generic inactive-unit fallback. The historical failed
    incident path above stays unchanged and cannot silently select this mode.
    The complete source/OAT/certificate/replay/live-route checks still apply.
    """
    receipt = BOOT_CUSTODY / 'BASELINE_RECOVERED.json'
    parent_trusted(receipt)
    meta = BOOT_CUSTODY.lstat()
    if (not stat.S_ISDIR(meta.st_mode)
            or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (0, 0, 0o700)
            or sha(checked_read(receipt, uid=0, gid=0, mode=0o600)) != BOOT_RECEIPT_SHA):
        raise ValueError('approved boot recovery receipt unavailable')
    parent_trusted(BOOT_SUPERVISOR)
    if sha(checked_read(BOOT_SUPERVISOR, uid=0, gid=0, mode=0o644,
                        maximum=32768)) != BOOT_SUPERVISOR_SHA:
        raise ValueError('boot supervisor source changed')
    for unit, expected in (
        (BROKER, ('inactive', 'dead', 'success', 'static')),
        (EXECUTOR, ('inactive', 'dead', 'success', 'static')),
        (SOCKET, ('inactive', 'dead', 'success', 'disabled')),
        ('omnilyzer-analytics-loopback.service', ('active', 'running', 'success', 'enabled')),
    ):
        result = subprocess.run(
            ('/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'SubState',
             '-p', 'Result', '-p', 'UnitFileState'),
            check=True, timeout=10, capture_output=True, text=True,
            stdin=subprocess.DEVNULL,
        )
        observed = dict(line.split('=', 1) for line in result.stdout.splitlines())
        keys = ('ActiveState', 'SubState', 'Result', 'UnitFileState')
        if set(observed) != set(keys) or tuple(observed[k] for k in keys) != expected:
            raise ValueError('unreviewed recovered boot service state')

# Section: tightly bounded systemd controls.
def systemctl(*args: str) -> None:
    """Invoke fixed systemctl actions and fail on errors."""
    subprocess.run(("/usr/bin/systemctl", *args), check=True, timeout=50,
                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def active(unit: str) -> bool:
    """Check named service health without inventing other units."""
    return subprocess.run(("/usr/bin/systemctl", "is-active", "--quiet", unit),
                          check=False, timeout=10,
                          stdin=subprocess.DEVNULL).returncode == 0


# Section: runtime service and real health observation before/after switch.
def verify_service_selection(expected_root: str) -> None:
    """Require exact selected source in both units and live private readiness."""
    from http.client import HTTPConnection
    for unit in (BROKER, EXECUTOR):
        result = subprocess.run(
            ("/usr/bin/systemctl", "show", unit, "-p", "WorkingDirectory", "--value"),
            check=True, timeout=10, stdin=subprocess.DEVNULL,
            capture_output=True, text=True,
        )
        if result.stdout.strip() != expected_root:
            raise ValueError("systemd selected different source")
    connection = HTTPConnection("127.0.0.1", 3141, timeout=3)
    try:
        connection.request("GET", "/readyz", headers={"Cache-Control": "no-store"})
        response = connection.getresponse()
        response.read(2049)
        if response.status != 200:
            raise ValueError("private Analytics no longer ready")
    finally:
        connection.close()

# Section: rollback custody and atomic root file writes.
def write_exclusive(path: Path, data: bytes, *, gid: int, mode: int) -> None:
    """Create one protected snapshot with O_EXCL and durable sync."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        os.fchown(fd, 0, gid)
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
    except Exception:
        raise


def atomic_replace(path: Path, data: bytes, *, gid: int, mode: int) -> None:
    """Replace only a predetermined regular file from root-owned protected temp."""
    temporary = path.with_name(path.name + ".m05-new-" + SHA)
    if temporary.exists() or temporary.is_symlink():
        raise ValueError("existing temporary file")
    try:
        write_exclusive(temporary, data, gid=gid, mode=mode)
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except BaseException:
        # Never let an incomplete temporary prevent the exact rollback.
        # Parent is root-owned and fixed; refuse unlinking unexpected objects.
        try:
            status = temporary.lstat()
        except FileNotFoundError:
            pass
        else:
            if (
                not stat.S_ISREG(status.st_mode)
                or (status.st_uid, status.st_gid) != (0, gid)
                or status.st_nlink != 1
                or stat.S_IMODE(status.st_mode) != mode
            ):
                raise ValueError("unexpected temporary; retain for inspection")
            temporary.unlink()
        raise


def fsync_rollback_custody() -> None:
    """Persist directory metadata of root-only rollback evidence.

    Fsync'ing preimage file data alone is insufficient: parent directory
    entry creation also needs durability before any protected file changes.
    """
    for path in (JOURNAL, JOURNAL.parent):
        fd = os.open(
            path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def journal(originals: tuple[tuple[Path, bytes, bytes, int, int], ...]) -> None:
    """Make single-use root-only rollback storage before touching service files."""
    # Check the existing trusted parent before creating this one-use journal.
    # JOURNAL itself must not be required to exist until os.mkdir succeeds.
    parent_trusted(JOURNAL)
    os.mkdir(JOURNAL, 0o700)
    for idx, (_, old, _, mode, gid) in enumerate(originals):
        write_exclusive(JOURNAL / f"preimage-{idx}", old, gid=0, mode=0o600)
    write_exclusive(JOURNAL / "manifest.json", json.dumps({
        "commit": SHA, "status": "snapshot-complete",
        "targets": [{"path": str(path), "old_sha256": sha(old),
                     "new_sha256": sha(new), "gid": gid, "mode": mode}
                    for path, old, new, mode, gid in originals],
    }, sort_keys=True).encode(), gid=0, mode=0o600)
    # Commit every selected preimage and its name BEFORE stopping broker.
    fsync_rollback_custody()


# Section: atomic source selection, bounded service outage and automatic rollback.
def cutover(originals: tuple[tuple[Path, bytes, bytes, int, int], ...], *,
            recovered_boot: bool = False) -> None:
    """Switch the exact selected plan after ROOT legacy attestation; fail closed."""
    if type(recovered_boot) is not bool:
        raise ValueError('invalid recovery boundary selection')
    boundary = recovered_boot_executor_boundary if recovered_boot else existing_failed_executor_boundary
    boundary()
    stable_legacy_state()
    journal(originals)
    try:
        systemctl("stop", BROKER)
        if active(EXECUTOR):
            systemctl("stop", EXECUTOR)
        systemctl("stop", SOCKET)
        for path, _, new, mode, gid in originals:
            atomic_replace(path, new, gid=gid, mode=mode)
        systemctl("daemon-reload")
        # This reset is permissible only after the exact root-certificate
        # and full owner/OAT/replay/source checks. Never reset an unknown
        # failure or re-consume a previous Task014 JTI.
        if not recovered_boot:
            systemctl("reset-failed", EXECUTOR)
            systemctl("reset-failed", SOCKET)
        systemctl("start", SOCKET)
        systemctl("start", BROKER)
        if not (active(SOCKET) and active(BROKER) and active("omnilyzer-analytics-loopback.service")):
            raise RuntimeError("service not ready after cutover")
        verify_service_selection(NEW_ROOT)
        write_exclusive(JOURNAL / "SOURCE_SWITCH_COMPLETE", SHA.encode(), gid=0, mode=0o600)
        fsync_rollback_custody()
    except BaseException:
        rollback_incomplete = None
        try:
            systemctl("stop", BROKER)
            if active(EXECUTOR):
                systemctl("stop", EXECUTOR)
            systemctl("stop", SOCKET)
            for path, old, _, mode, gid in originals:
                atomic_replace(path, old, gid=gid, mode=mode)
            systemctl("daemon-reload")
            # Verify every restored byte, owner, mode, and bound path BEFORE
            # attempting to restart the original signed0.16 broker. An
            # interrupted replace or wrong protected file must not be
            # misreported as successful rollback.
            for path, old, _, mode, gid in originals:
                if checked_read(path,uid=0,gid=gid,mode=mode) != old:
                    raise ValueError("old protected configuration not restored")
            if active(SOCKET) or active(EXECUTOR):
                raise ValueError("previously failed socket/executor not fail-closed")
            if not recovered_boot:
                systemctl("start", BROKER)
            verify_service_selection(OLD_ROOT)
            if recovered_boot:
                recovered_boot_executor_boundary()
            write_exclusive(JOURNAL / ("ROLLBACK_TO_330F_BOOT_BASELINE" if recovered_boot
                                       else "ROLLBACK_TO_330F_FAILCLOSED"),
                            SHA.encode(), gid=0, mode=0o600)
            fsync_rollback_custody()
        except BaseException as failure:
            rollback_incomplete = failure
            # Best-effort durable RED evidence. If storage itself failed,
            # the original preimages are retained and external read-only
            # root inspection is still required. Never auto-retry.
            try:
                write_exclusive(JOURNAL / "ROLLBACK_UNVERIFIED_HOLD",
                                SHA.encode(), gid=0, mode=0o600)
                fsync_rollback_custody()
            except BaseException:
                pass
        if rollback_incomplete is not None:
            raise RuntimeError("M05_CFC_ROLLBACK_UNVERIFIED_HOLD") from rollback_incomplete
        raise


# Section: one exact Docker29 partial-retirement recovery, never a replay retry.
D29_SHA = 'cd3f1904baac54ba7d58fdb06223ce5fd4465ad2'
D29_ROOT = Path('/opt/omnilyzer/deployment/analytics-app-release-' + D29_SHA)
D29_REVIEW = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-recovery-cutover-cd3f-20261205/payload')
D29_HANDOFF = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-source-stage-cd3f-20261205')
D29_MANIFEST_SHA = '2842b4716a49a0f674973535880553e08691a4ed3b91162540f305a7dbfaec22'
# Current installed baa5 is a separate authority from the proposed target.
# Never derive its trusted hashes from a later target's replacement map.
D29_CURRENT_REPLACEMENTS_SHA = {
    'deployment/analytics_executor.py': 'ebcd5c91e52e8c5f0817484e93c9f9a3d4501f1c225bf73a59ab38133f79a1b4',
    'deployment/analytics_route_journal.py': '23b32b2f767655330cea5e242467cb0b7445e245f52bb7f3666a00425268d26a',
}
D29_PENDING = ROUTE.with_name('slot-retirement.json')
D29_PENDING_SHA = '6802dbd556b89397665936e36f8671635779cda29724e9c8003c9ac7fd7749c8'
D29_REPLAY_SHA = '0dd19465f271c911d6ad0b011a18be04f90dd3872d869682b9c178dadc80d293'
D29_REQUEST = 'a94d95e133dbe394a60b586a22ccfebe746fad83ed10f24b4c2c5b27bb10bfb7'
D29_CUSTODY = Path('/var/lib/omnilyzer/deployment/.m05-docker29-retirement-47496526299')
D29_INITIAL_CUSTODY = D29_CUSTODY
D29_RESUME_CUSTODY = Path('/var/lib/omnilyzer/deployment/.m05-docker29-retirement-47496526299-resume-cd3f-20261205')
D29_BLUE = '227318fc3e8f4a9e2c6b6a6a269f4a2de4052c785ac05014d77a30c93fc4fb47'
D29_BLUE_IMAGE = 'oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:6dbdc6319218b19257311d2885e9f697a75fc6066b4eef34068cc8ae6a51c1f1'
D29_PLAN = (
    (PLAN[0][0], '33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a', 'f816a1f70687e03ac83ff787814681ede4a642f262cf7ef89a8cfad35d6899a5', 0o640, 990),
    (PLAN[1][0], '33cd898244db3e38c9656711bfa0cdbb674ade669757a94cd269afcbacf5d37a', 'f816a1f70687e03ac83ff787814681ede4a642f262cf7ef89a8cfad35d6899a5', 0o640, 991),
    (PLAN[2][0], PLAN[2][1], 'aea2793f2d07460fabb1177de61ee97b88f14d54d27a6d141c8c80fded84ca47', 0o644, 0),
    (PLAN[3][0], PLAN[3][1], 'f6674ecf0556312f7995467ab8126a92c6b39211bdcc5dcd7b7f9cb667ee24a8', 0o644, 0),
)
D29_LOOPBACK = 'omnilyzer-analytics-loopback.service'


def d29_previous_quiesced_rollback():
    """Qualify the actual completed first rollback; never erase its custody."""
    p = D29_INITIAL_CUSTODY
    parent_trusted(p / 'manifest.json')
    st = p.lstat()
    expected = {
        'manifest.json': '0783352660f8a0b67e770b123be23b7de44fb38c534aa1bc32215fbd7d236051',
        'ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING': 'eba00912c2eb51adaac87c3ef8c8c9a2ffdde9a983d6f25ad648368062dc1601',
        'pending-before.json': D29_PENDING_SHA,
        **{'config-before-' + str(i): row[1] for i, row in enumerate(D29_PLAN)},
    }
    if (not stat.S_ISDIR(st.st_mode)
            or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o700)
            or set(os.listdir(p)) != set(expected)):
        raise ValueError('Docker29 original rollback custody changed')
    for name, digest in expected.items():
        if sha(checked_read(p / name, uid=0, gid=0, mode=0o600)) != digest:
            raise ValueError('Docker29 original rollback evidence changed')
    for unit, result in ((BROKER, 'success'), (SOCKET, 'success'),
                         (EXECUTOR, 'success'), (D29_LOOPBACK, 'exit-code')):
        state = d29_unit_state(unit)
        if state != {'LoadState': 'loaded', 'ActiveState': 'inactive',
                     'SubState': 'dead', 'Result': result}:
            raise ValueError('Docker29 original controllers not quiesced')
    verify_service_selection(str(SOURCE))


def d29_unit_state(unit):
    """Read fixed controller state, including whether PID1 loaded the unit."""
    if unit not in (BROKER, SOCKET, EXECUTOR, D29_LOOPBACK):
        raise ValueError('Docker29 unknown unit')
    r = subprocess.run(('/usr/bin/systemctl', 'show', unit, '-p', 'LoadState',
                        '-p', 'ActiveState', '-p', 'SubState', '-p', 'Result'),
                       check=True, timeout=10, capture_output=True, text=True)
    v = dict(line.split('=', 1) for line in r.stdout.splitlines())
    if set(v) != {'LoadState', 'ActiveState', 'SubState', 'Result'}:
        raise ValueError('Docker29 ambiguous unit state')
    return v


def d29_failed_reset_plan():
    """Reset only a loaded known failure; stopped healthy units need no reset.

    A stopped unit may be garbage-collected by PID1 during daemon-reload.
    Do not issue reset-failed blindly against inactive units. This is not
    evidence that such a reset caused the original generic HOLD.
    """
    result = []
    for unit in (EXECUTOR, SOCKET, D29_LOOPBACK):
        v = d29_unit_state(unit)
        if v['LoadState'] != 'loaded':
            raise ValueError('Docker29 controller not loaded')
        if v['ActiveState'] == 'inactive' and v['SubState'] == 'dead' and v['Result'] in ('success', 'exit-code'):
            continue
        allowed = ('exit-code', 'service-start-limit-hit') if unit == SOCKET else ('exit-code',)
        if v['ActiveState'] == 'failed' and v['SubState'] == 'failed' and v['Result'] in allowed:
            result.append(unit)
        else:
            raise ValueError('Docker29 controller changed before reset')
    return tuple(result)


def d29_inputs():
    """Closed four-file baa5->cd3f delta; never rotate workflow or other pins."""
    result = []
    for name, before, after, mode, gid in D29_PLAN:
        path = Path(name)
        parent_trusted(path)
        old = checked_read(path, uid=0, gid=gid, mode=mode)
        new = checked_read(D29_REVIEW / name.lstrip('/'), uid=1005, gid=1005, mode=0o400)
        if sha(old) != before or sha(new) != after:
            raise ValueError('Docker29 exact preimage/payload mismatch')
        if name.endswith('.json'):
            a, b = load_json(old), load_json(new)
            if (set(a) != set(b)
                    or {k for k in a if a[k] != b[k]} != {'reviewed_installed_commit', 'source_sha256'}
                    or a['reviewed_installed_commit'] != SHA
                    or b['reviewed_installed_commit'] != D29_SHA
                    or a['expected_workflow_sha'] != BOOT_WORKFLOW
                    or b['expected_workflow_sha'] != BOOT_WORKFLOW
                    or set(a['source_sha256']) != set(b['source_sha256'])
                    or {k for k in a['source_sha256'] if a['source_sha256'][k] != b['source_sha256'][k]}
                        != {'deployment/analytics_executor.py', 'deployment/analytics_route_journal.py', 'deployment/analytics_first_install.py'}):
                raise ValueError('Docker29 unrelated authority delta')
        elif new != old.replace(str(SOURCE).encode(), str(D29_ROOT).encode()) or old.count(str(SOURCE).encode()) != 1:
            raise ValueError('Docker29 unrelated service delta')
        result.append((path, old, new, mode, gid))
    return tuple(result)


def d29_sources(*, staged, target_sha=D29_SHA, root=D29_ROOT,
                handoff=D29_HANDOFF, manifest_sha=D29_MANIFEST_SHA):
    """Review user payloads offline, or strictly qualify the staged closed tree."""
    if type(staged) is not bool:
        raise ValueError('Docker29 source mode')
    raw = checked_read(handoff / 'manifest.json', uid=1005, gid=1005, mode=0o400)
    if sha(raw) != manifest_sha:
        raise ValueError('Docker29 manifest changed')
    m = load_json(raw)
    if (m['target_commit'] != target_sha or m['baseline_commit'] != BASE_SHA
            or len(m['baseline_files_sha256']) != 76
            or set(m['replacement_sha256']) != {'deployment/analytics_executor.py', 'deployment/analytics_route_journal.py', 'deployment/analytics_first_install.py'}):
        raise ValueError('Docker29 source inventory')
    base = root if staged else Path(OLD_ROOT)
    parent_trusted(base / 'deployment/analytics_first_install.py')
    meta = base.lstat()
    if not stat.S_ISDIR(meta.st_mode) or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (0, 0, 0o755):
        raise ValueError('Docker29 source root metadata')
    dirs, names = [], []
    for directory, folders, files in os.walk(base, followlinks=False):
        for folder in folders:
            p = Path(directory) / folder
            st = p.lstat()
            if not stat.S_ISDIR(st.st_mode) or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o755):
                raise ValueError('Docker29 source directory')
            dirs.append(p.relative_to(base).as_posix())
        names.extend((Path(directory) / name).relative_to(base).as_posix() for name in files)
    if sorted(names) != sorted(m['baseline_files_sha256']) or sorted(dirs) != m['root_directories']:
        raise ValueError('Docker29 closed source tree changed')
    for name, expected in {**m['baseline_files_sha256'], **m['replacement_sha256']}.items():
        replacement = not staged and name in m['replacement_sha256']
        p = handoff / 'payload' / name if replacement else base / name
        raw = checked_read(p, uid=1005 if replacement else 0, gid=1005 if replacement else 0,
                           mode=0o400 if replacement else 0o644, maximum=1048576)
        if sha(raw) != expected:
            raise ValueError('Docker29 source hash mismatch')


    # The live read-only observer below imports current baa5, never unpinned
    # user source. Rehash its entire closed root before that first import.
    current_expected = {**m['baseline_files_sha256'], **D29_CURRENT_REPLACEMENTS_SHA}
    parent_trusted(SOURCE / 'deployment/analytics_active_state_review.py')
    meta = SOURCE.lstat()
    if not stat.S_ISDIR(meta.st_mode) or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (0, 0, 0o755):
        raise ValueError('Docker29 current source root metadata')
    current_names, current_dirs = [], []
    for directory, folders, files in os.walk(SOURCE, followlinks=False):
        for folder in folders:
            p = Path(directory) / folder
            meta = p.lstat()
            if not stat.S_ISDIR(meta.st_mode) or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (0, 0, 0o755):
                raise ValueError('Docker29 current source directory')
            current_dirs.append(p.relative_to(SOURCE).as_posix())
        for name in files:
            p = Path(directory) / name
            relative = p.relative_to(SOURCE).as_posix()
            if relative not in current_expected or sha(checked_read(p, uid=0, gid=0, mode=0o644, maximum=1048576)) != current_expected[relative]:
                raise ValueError('Docker29 current source changed before observation')
            current_names.append(relative)
    if sorted(current_names) != sorted(current_expected) or sorted(current_dirs) != m['root_directories']:
        raise ValueError('Docker29 current source closure changed')


def d29_records(*, archived=False, retirement_phase='retirement_pending', spent_run=47496526299):
    """Bind the exact failed run; no SQLite write, expiry reset or new authority."""
    meta = ROUTE.parent.lstat()
    if (not stat.S_ISDIR(meta.st_mode)
            or (meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)) != (991, 991, 0o700)
            or type(archived) is not bool
            or set(os.listdir(ROUTE.parent)) != ({'transaction.json', 'executions'} if archived else {'transaction.json', 'slot-retirement.json', 'executions'})):
        raise ValueError('Docker29 route directory identity or inventory changed')
    if sha(checked_read(ROUTE, uid=991, gid=991, mode=0o600)) != '284ef19a135a519d3412ff2a013ff365eae0f432bd4dd8f689e0681b7c548917':
        raise ValueError('Docker29 original route changed')
    pending_path = D29_RESUME_CUSTODY / 'original-retirement.uid991.json' if archived else D29_PENDING
    pending = checked_read(pending_path, uid=991, gid=991, mode=0o600)
    if sha(pending) != D29_PENDING_SHA:
        raise ValueError('Docker29 pending intent changed')
    v = load_json(pending)
    if (v['phase'] != retirement_phase or v['request_sha256'] != D29_REQUEST
            or v['active_container_id'] != LEGACY_CONTAINER
            or v['dormant_container_id'] != D29_BLUE):
        raise ValueError('Docker29 failed identity mismatch')
    if sha(checked_read(CERT, uid=0, gid=991, mode=0o440)) != '32f36a688022d1ceafb2a101682c73c28bcc1470e9c087c92b18336079a1def6':
        raise ValueError('Docker29 root certificate changed')
    if sha(checked_read(LEGACY_FINAL_RECEIPT, uid=0, gid=0, mode=0o600, maximum=65536)) != LEGACY_FINAL_RECEIPT_SHA:
        raise ValueError('Docker29 root release receipt changed')
    if sha(checked_read(Path(CORE_BROKER_CONFIG), uid=0, gid=990, mode=0o640)) != BOOT_PLAN[-1][1]:
        raise ValueError('Docker29 shared workflow authority changed')
    if any(os.path.lexists(str(REPLAY) + suffix) for suffix in ('-wal', '-shm', '-journal')):
        raise ValueError('Docker29 live replay sidecar')
    if sha(checked_read(REPLAY, uid=0, gid=992, mode=0o660, maximum=10485760)) != D29_REPLAY_SHA:
        raise ValueError('Docker29 replay changed')
    c = sqlite3.connect(REPLAY.as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        if c.execute('SELECT status,executor_request_sha256 FROM consumptions WHERE github_run_id=? AND github_run_attempt=1', (spent_run,)).fetchall() != [('executing', D29_REQUEST)]:
            raise ValueError('Docker29 spent run state changed')
    finally:
        c.close()
    return pending


def d29_services():
    """Only the observed partial-retirement failure; no generic failed fallback."""
    for unit, expected in ((BROKER, ('active', 'running', 'success')), (SOCKET, ('active', 'listening', 'success')),
                           (EXECUTOR, ('failed', 'failed', 'exit-code')),
                           ('nginx.service', ('active', 'running', 'success'))):
        r = subprocess.run(('/usr/bin/systemctl', 'show', unit, '-p', 'ActiveState', '-p', 'SubState', '-p', 'Result'), check=True, timeout=10, capture_output=True, text=True)
        v = dict(x.split('=', 1) for x in r.stdout.splitlines())
        if set(v) != {'ActiveState', 'SubState', 'Result'} or tuple(v[k] for k in ('ActiveState', 'SubState', 'Result')) != expected:
            raise ValueError('Docker29 changed service state')
    r = subprocess.run(('/usr/bin/systemctl', 'show', D29_LOOPBACK, '-p', 'ActiveState', '-p', 'SubState', '-p', 'Result'), check=True, timeout=10, capture_output=True, text=True)
    v = dict(x.split('=', 1) for x in r.stdout.splitlines())
    if v not in ({'ActiveState': 'activating', 'SubState': 'auto-restart', 'Result': 'exit-code'}, {'ActiveState': 'failed', 'SubState': 'failed', 'Result': 'exit-code'}):
        raise ValueError('Docker29 unknown loopback failure')
    verify_service_selection(str(SOURCE))


def d29_live():
    """Exact stopped blue + healthy signed green and private routes, read-only."""
    code = ('import sys;sys.path.insert(0,' + repr(str(SOURCE)) + ');'
            'from deployment.analytics_active_state_review import inspect_analytics_active_state,inspect_dormant_analytics_candidate;'
            'from deployment.analytics_loopback_guard import _raw_rules;'
            'a=inspect_analytics_active_state();'
            'assert a.active_slot=="green" and a.active_image==' + repr(LEGACY_IMAGE) + ' and a.active_container_id==' + repr(LEGACY_CONTAINER) + ';'
            'inspect_dormant_analytics_candidate(active=a,expected_slot="blue",expected_image=' + repr(D29_BLUE_IMAGE) + ',expected_container_id=' + repr(D29_BLUE) + ');'
            'assert sorted(r["id"] for r in _raw_rules())==[2,3];print("D29_UNCHANGED_SIGNED_ROUTE_AND_STOPPED_BLUE_PASS")')
    r = subprocess.run(('/usr/bin/setpriv', '--reuid', '991', '--regid', '991', '--init-groups', '--no-new-privs', '/opt/omnilyzer/deployment/venv/bin/python', '-I', '-B', '-c', code), capture_output=True, text=True, timeout=30)
    if r.returncode or r.stdout.strip() != 'D29_UNCHANGED_SIGNED_ROUTE_AND_STOPPED_BLUE_PASS':
        raise ValueError('Docker29 live stopped-slot boundary failed')


def d29_selected_admission(*, source_root=D29_ROOT, source_sha=D29_SHA):
    """Actual UID991 source loader and legacy admission, without a socket request."""
    code = ('import os,sys;sys.path.insert(0,' + repr(str(source_root)) + ');'
            'os.environ["ANALYTICS_REVIEWED_SUPERVISOR_V2"]="1";'
            'from deployment.analytics_executor_service_config import load_analytics_executor_service_config;'
            'from deployment.analytics_route_journal import AnalyticsRouteJournal;'
            'from deployment.analytics_executor import _review_root_attested_legacy_0160_restart;'
            's,i=load_analytics_executor_service_config(require_successor=True);'
            'assert s["reviewed_installed_commit"]==' + repr(source_sha) + ' and i["expected_workflow_sha"]==' + repr(BOOT_WORKFLOW) + ';'
            'j=AnalyticsRouteJournal();'
            'assert _review_root_attested_legacy_0160_restart(journal=j,intent=j.read(),identities=i) is None;'
            'print("D29_SELECTED_UID991_READONLY_ADMISSION_PASS")')
    r = subprocess.run(('/usr/bin/setpriv', '--reuid', '991', '--regid', '991', '--init-groups', '--no-new-privs', '/opt/omnilyzer/deployment/venv/bin/python', '-I', '-B', '-c', code), capture_output=True, text=True, timeout=30)
    if r.returncode or r.stdout.strip() != 'D29_SELECTED_UID991_READONLY_ADMISSION_PASS':
        raise ValueError('Docker29 selected UID991 admission failed')


def d29_sync():
    for p in (D29_CUSTODY, D29_CUSTODY.parent, ROUTE.parent):
        fd = os.open(p, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def d29_move_pending(*, restore=False):
    """Durable same-filesystem archival under the original directory flock."""
    import fcntl
    fd = os.open(ROUTE.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        archive = D29_CUSTODY / 'original-retirement.uid991.json'
        src, dest = (archive, D29_PENDING) if restore else (D29_PENDING, archive)
        if dest.exists() or dest.is_symlink() or sha(checked_read(src, uid=991, gid=991, mode=0o600)) != D29_PENDING_SHA:
            raise ValueError('Docker29 retirement archive collision or drift')
        # Linux RENAME_NOREPLACE, matching the existing completion journal's
        # no-overwrite rule without widening its completion-only helper.
        import ctypes
        lib = ctypes.CDLL(None, use_errno=True)
        rename = lib.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(src), -100, os.fsencode(dest), 1) != 0:
            raise OSError(ctypes.get_errno(), 'Docker29 exclusive pending rename failed')
        d29_sync()
    finally:
        os.close(fd)


def d29_recover(originals, pending, *, spent_run=47496526299):
    """One approved recovery, with quiesced old-source rollback on failure.

    NO Docker stop/start/remove, DB write, replay update or workflow dispatch.
    The exact original stopped blue is retained. Failed signed request remains
    spent; root archives its durable pending intent only before a NEW request.
    """
    parent_trusted(D29_CUSTODY)
    os.mkdir(D29_CUSTODY, 0o700)
    for i, (_, old, _, _, _) in enumerate(originals):
        write_exclusive(D29_CUSTODY / ('config-before-' + str(i)), old, gid=0, mode=0o600)
    write_exclusive(D29_CUSTODY / 'pending-before.json', pending, gid=0, mode=0o600)
    write_exclusive(D29_CUSTODY / 'manifest.json', json.dumps({'target': D29_SHA, 'spent_run': spent_run, 'pending_sha256': D29_PENDING_SHA, 'replay_sha256': D29_REPLAY_SHA, 'targets': [str(row[0]) for row in originals]}, sort_keys=True).encode(), gid=0, mode=0o600)
    d29_sync()
    phase = 'stop_controllers'
    try:
        for unit in (BROKER, SOCKET, EXECUTOR, D29_LOOPBACK):
            phase = 'stop:' + unit
            systemctl('stop', unit)
        phase = 'confirm_stopped'
        if any(active(u) for u in (BROKER, SOCKET, EXECUTOR, D29_LOOPBACK)):
            raise ValueError('Docker29 controllers not stopped')
        phase = 'stopped_records'
        if d29_records() != pending:
            raise ValueError('Docker29 changed preimage after stop')
        phase = 'stopped_live_route'
        d29_live()
        phase = 'archive_pending'
        d29_move_pending()
        for path, _, new, mode, gid in originals:
            phase = 'select:' + str(path)
            atomic_replace(path, new, gid=gid, mode=mode)
        phase = 'daemon_reload'
        systemctl('daemon-reload')
        phase = 'selected_uid991_admission'
        d29_selected_admission()
        phase = 'failed_reset_plan'
        for unit in d29_failed_reset_plan():
            phase = 'reset_failed:' + unit
            systemctl('reset-failed', unit)
        for unit in (D29_LOOPBACK, SOCKET, BROKER):
            phase = 'start:' + unit
            systemctl('start', unit)
        phase = 'recovered_active'
        if not all(active(u) for u in (D29_LOOPBACK, SOCKET, BROKER)):
            raise ValueError('Docker29 recovered controllers not active')
        phase = 'selected_manager_source'
        verify_service_selection(str(D29_ROOT))
        phase = 'recovered_live_route'
        d29_live()
        phase = 'preserved_replay_and_archive'
        if sha(checked_read(REPLAY, uid=0, gid=992, mode=0o660, maximum=10485760)) != D29_REPLAY_SHA or D29_PENDING.exists() or D29_PENDING.is_symlink():
            raise ValueError('Docker29 replay or archived intent changed')
        phase = 'success_receipt'
        write_exclusive(D29_CUSTODY / 'RECOVERED_NOT_TASK014_ACCEPTANCE', D29_SHA.encode(), gid=0, mode=0o600)
        d29_sync()
    except BaseException as original:
        # Preserve bounded trusted phase/category before restoring files.
        # Never record argv, stderr, credentials, exception text or JWTs.
        try:
            failure = {'phase': phase, 'category': type(original).__name__}
            if isinstance(original, subprocess.CalledProcessError):
                failure['returncode'] = original.returncode
            write_exclusive(D29_CUSTODY / 'FAILURE.json',
                            json.dumps(failure, sort_keys=True).encode(), gid=0, mode=0o600)
            d29_sync()
        except BaseException:
            pass  # Logging must never prevent rollback.
        try:
            for unit in (BROKER, SOCKET, EXECUTOR, D29_LOOPBACK):
                systemctl('stop', unit)
            for path, old, _, mode, gid in originals:
                atomic_replace(path, old, gid=gid, mode=mode)
                if checked_read(path, uid=0, gid=gid, mode=mode) != old:
                    raise ValueError('Docker29 rollback config mismatch')
            archive = D29_CUSTODY / 'original-retirement.uid991.json'
            if archive.exists() or archive.is_symlink():
                d29_move_pending(restore=True)
            d29_records()
            systemctl('daemon-reload')
            verify_service_selection(str(SOURCE))
            if any(active(u) for u in (BROKER, SOCKET, EXECUTOR, D29_LOOPBACK)):
                raise ValueError('Docker29 rollback controllers not quiesced')
            write_exclusive(D29_CUSTODY / 'ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING', D29_SHA.encode(), gid=0, mode=0o600)
            d29_sync()
        except BaseException as error:
            try:
                write_exclusive(D29_CUSTODY / 'ROLLBACK_UNVERIFIED_HOLD', D29_SHA.encode(), gid=0, mode=0o600)
                d29_sync()
            except BaseException:
                pass
            raise RuntimeError('M05_D29_ROLLBACK_UNVERIFIED_HOLD') from error
        raise


def d29_main(argv):
    global D29_CUSTODY
    if argv not in (['--preflight-docker29'], ['--recover-docker29'],
                    ['--preflight-docker29-resume'], ['--resume-docker29']):
        raise ValueError('Docker29 unsupported operation')
    import socket
    if socket.gethostname() != 'omnilyzerdev' or (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0):
        raise PermissionError('Docker29 exact DEV root required')
    st = OPERATOR.lstat()
    if Path(__file__) != OPERATOR or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_nlink) != (0, 0, 0o500, 1) or not stat.S_ISREG(st.st_mode):
        raise PermissionError('Docker29 operator not root installed')
    resume = argv in (['--preflight-docker29-resume'], ['--resume-docker29'])
    previous_custody = D29_CUSTODY
    try:
        if resume:
            d29_previous_quiesced_rollback()
            D29_CUSTODY = D29_RESUME_CUSTODY
        if D29_CUSTODY.exists() or D29_CUSTODY.is_symlink():
            raise ValueError('Docker29 one-use custody exists')
        originals = d29_inputs()
        d29_sources(staged=True)
        pending = d29_records()
        if not resume:
            d29_services()
        d29_live()
        if argv in (['--preflight-docker29'], ['--preflight-docker29-resume']):
            print('M05_D29_RECOVERY_PREFLIGHT_PASS', D29_SHA)
            return
        d29_recover(originals, pending)
        print('M05_D29_RECOVERY_PASS_NOT_TASK014_ACCEPTANCE', D29_SHA)
    finally:
        D29_CUSTODY = previous_custody


# Section: exact reviewed completion fix AFTER the successful be6a resume.
RF_SHA = '270eddbdf09309d7c62d903fc054c75e7be75a67'
RF_ROOT = Path('/opt/omnilyzer/deployment/analytics-app-release-' + RF_SHA)
RF_HANDOFF = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-source-stage-270e-20261205')
RF_REVIEW = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-recovery-cutover-270e-20261205/payload')
RF_MANIFEST_SHA = '92026eaeb1b179645068bb4b52ce57f0a4849353672894529073c7d812b852ab'
RF_CUSTODY = Path('/var/lib/omnilyzer/deployment/.m05-completion-fix-270e-20261205')
RF_PLAN = (('/etc/omnilyzer/deployment/broker/analytics.json', 'f816a1f70687e03ac83ff787814681ede4a642f262cf7ef89a8cfad35d6899a5', 'c9d8e234cd696aba0ded18d79539d47b458ee2baa72dbe1079ccd7c77db57034', 416, 990), ('/etc/omnilyzer/deployment/dev/analytics-executor.json', 'f816a1f70687e03ac83ff787814681ede4a642f262cf7ef89a8cfad35d6899a5', 'c9d8e234cd696aba0ded18d79539d47b458ee2baa72dbe1079ccd7c77db57034', 416, 991), ('/etc/systemd/system/omnilyzer-deployment-analytics-executor.service.d/analytics-v2-source.conf', 'f6674ecf0556312f7995467ab8126a92c6b39211bdcc5dcd7b7f9cb667ee24a8', '7c0e37bce250ffcc33c7374675ee50ff7bfcfa806a44b510f47107f7493b27e1', 420, 0), ('/etc/systemd/system/omnilyzer-deployment-broker.service.d/analytics-v2-source.conf', 'aea2793f2d07460fabb1177de61ee97b88f14d54d27a6d141c8c80fded84ca47', '1eb1c3446caefdb7120cf7d3d4fb45e70893bb76a719c7e4141c32ab44eeb5fa', 420, 0))


def rf_recovered_custody():
    """Both original one-use attempts remain exact, including the UID991 archive."""
    common = {'manifest.json': '0783352660f8a0b67e770b123be23b7de44fb38c534aa1bc32215fbd7d236051',
              'pending-before.json': D29_PENDING_SHA,
              **{'config-before-' + str(i): row[1] for i, row in enumerate(D29_PLAN)}}
    receipt_sha = 'eba00912c2eb51adaac87c3ef8c8c9a2ffdde9a983d6f25ad648368062dc1601'
    for directory, marker, archive in (
        (D29_INITIAL_CUSTODY, 'ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING', False),
        (D29_RESUME_CUSTODY, 'RECOVERED_NOT_TASK014_ACCEPTANCE', True),
    ):
        parent_trusted(directory / 'manifest.json')
        st = directory.lstat()
        expected = {**common, marker: receipt_sha}
        if archive:
            expected['original-retirement.uid991.json'] = D29_PENDING_SHA
        if (not stat.S_ISDIR(st.st_mode)
                or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o700)
                or set(os.listdir(directory)) != set(expected)):
            raise ValueError('completion fix prior recovery custody changed')
        for name, digest in expected.items():
            uid, gid = (991, 991) if name == 'original-retirement.uid991.json' else (0, 0)
            if sha(checked_read(directory / name, uid=uid, gid=gid, mode=0o600)) != digest:
                raise ValueError('completion fix prior recovery evidence changed')


def rf_inputs():
    """Only exact four-file cd3f -> 270e source selection; no authority change."""
    rows = []
    raw_manifest = checked_read(RF_HANDOFF / 'manifest.json', uid=1005, gid=1005, mode=0o400)
    if sha(raw_manifest) != RF_MANIFEST_SHA:
        raise ValueError('completion fix source manifest changed')
    manifest = load_json(raw_manifest)
    for name, before, after, mode, gid in RF_PLAN:
        path = Path(name)
        parent_trusted(path)
        old = checked_read(path, uid=0, gid=gid, mode=mode)
        new = checked_read(RF_REVIEW / name.lstrip('/'), uid=1005, gid=1005, mode=0o400)
        if sha(old) != before or sha(new) != after:
            raise ValueError('completion fix preimage or target changed')
        if name.endswith('.json'):
            a, b = load_json(old), load_json(new)
            if (set(a) != set(b)
                    or {key for key in a if a[key] != b[key]} != {'reviewed_installed_commit', 'source_sha256'}
                    or a['reviewed_installed_commit'] != D29_SHA
                    or b['reviewed_installed_commit'] != RF_SHA
                    or a['expected_workflow_sha'] != BOOT_WORKFLOW
                    or b['expected_workflow_sha'] != BOOT_WORKFLOW
                    or set(a['source_sha256']) != set(b['source_sha256'])
                    or {key for key in a['source_sha256'] if a['source_sha256'][key] != b['source_sha256'][key]}
                    != {'deployment/analytics_executor.py', 'deployment/analytics_route_journal.py'}
                    or any(b['source_sha256'][key] != value for key, value in manifest['replacement_sha256'].items())):
                raise ValueError('completion fix authority delta widened')
        elif (old.count(str(D29_ROOT).encode()) != 1
                or new != old.replace(str(D29_ROOT).encode(), str(RF_ROOT).encode())):
            raise ValueError('completion fix unit delta widened')
        rows.append((path, old, new, mode, gid))
    return tuple(rows)


def rf_sources(*, staged):
    """Qualify both closed old/current trees and the same pinned new stage bytes."""
    d29_sources(staged=True)
    d29_sources(staged=staged, target_sha=RF_SHA, root=RF_ROOT,
                handoff=RF_HANDOFF, manifest_sha=RF_MANIFEST_SHA)


def rf_boundary(root):
    """Healthy recovered controllers, idle executor, unchanged signed private route."""
    for unit, active_state, sub in ((BROKER, 'active', 'running'),
                                    (SOCKET, 'active', 'listening'),
                                    (EXECUTOR, 'inactive', 'dead'),
                                    (D29_LOOPBACK, 'active', 'running')):
        if d29_unit_state(unit) != {'LoadState': 'loaded', 'ActiveState': active_state,
                                   'SubState': sub, 'Result': 'success'}:
            raise ValueError('completion fix controller boundary changed')
    verify_service_selection(str(root))
    d29_records(archived=True)
    d29_live()


def rf_sync():
    for path in (RF_CUSTODY, RF_CUSTODY.parent):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def rf_switch(originals):
    """One source switch; on failure restore the actually healthy cd3f baseline."""
    parent_trusted(RF_CUSTODY)
    os.mkdir(RF_CUSTODY, 0o700)
    for i, (_, old, _, _, _) in enumerate(originals):
        write_exclusive(RF_CUSTODY / ('config-before-' + str(i)), old, gid=0, mode=0o600)
    write_exclusive(RF_CUSTODY / 'manifest.json', json.dumps({
        'previous': D29_SHA, 'target': RF_SHA, 'replay_sha256': D29_REPLAY_SHA,
        'targets': [{'path': str(p), 'before': sha(a), 'after': sha(b)} for p, a, b, _, _ in originals],
    }, sort_keys=True).encode(), gid=0, mode=0o600)
    rf_sync()
    phase = 'stop_controllers'
    try:
        for unit in (BROKER, SOCKET, EXECUTOR):
            phase = 'stop:' + unit
            systemctl('stop', unit)
        phase = 'stopped_records'
        if any(active(unit) for unit in (BROKER, SOCKET, EXECUTOR)):
            raise ValueError('completion fix controllers not stopped')
        d29_records(archived=True)
        d29_live()
        for path, _, new, mode, gid in originals:
            phase = 'select:' + str(path)
            atomic_replace(path, new, gid=gid, mode=mode)
        phase = 'daemon_reload'
        systemctl('daemon-reload')
        phase = 'selected_uid991_admission'
        d29_selected_admission(source_root=RF_ROOT, source_sha=RF_SHA)
        for unit in (SOCKET, BROKER):
            phase = 'start:' + unit
            systemctl('start', unit)
        phase = 'new_boundary'
        rf_boundary(RF_ROOT)
        phase = 'success_receipt'
        write_exclusive(RF_CUSTODY / 'SOURCE_SWITCH_COMPLETE', RF_SHA.encode(), gid=0, mode=0o600)
        rf_sync()
    except BaseException as original:
        try:
            failure = {'phase': phase, 'category': type(original).__name__}
            if isinstance(original, subprocess.CalledProcessError):
                failure['returncode'] = original.returncode
            write_exclusive(RF_CUSTODY / 'FAILURE.json', json.dumps(failure, sort_keys=True).encode(), gid=0, mode=0o600)
            rf_sync()
        except BaseException:
            pass
        try:
            for unit in (BROKER, SOCKET, EXECUTOR):
                systemctl('stop', unit)
            for path, old, _, mode, gid in originals:
                atomic_replace(path, old, gid=gid, mode=mode)
                if checked_read(path, uid=0, gid=gid, mode=mode) != old:
                    raise ValueError('completion fix rollback bytes changed')
            systemctl('daemon-reload')
            d29_selected_admission()
            for unit in (SOCKET, BROKER):
                systemctl('start', unit)
            rf_boundary(D29_ROOT)
            write_exclusive(RF_CUSTODY / 'ROLLBACK_TO_RECOVERED_CD3F', D29_SHA.encode(), gid=0, mode=0o600)
            rf_sync()
        except BaseException as error:
            for unit in (BROKER, SOCKET, EXECUTOR):
                try:
                    systemctl('stop', unit)
                except BaseException:
                    pass
            try:
                write_exclusive(RF_CUSTODY / 'ROLLBACK_UNVERIFIED_HOLD', RF_SHA.encode(), gid=0, mode=0o600)
                rf_sync()
            except BaseException:
                pass
            raise RuntimeError('M05_COMPLETION_FIX_ROLLBACK_UNVERIFIED_HOLD') from error
        raise


def rf_main(argv):
    if argv not in (['--preflight-review-fix'], ['--switch-review-fix']):
        raise ValueError('completion fix unsupported operation')
    import socket
    if socket.gethostname() != 'omnilyzerdev' or (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0):
        raise PermissionError('completion fix exact DEV root required')
    parent_trusted(OPERATOR)
    if Path(__file__) != OPERATOR:
        raise PermissionError('completion fix operator path changed')
    checked_read(OPERATOR, uid=0, gid=0, mode=0o500, maximum=131072)
    if RF_CUSTODY.exists() or RF_CUSTODY.is_symlink():
        raise ValueError('completion fix one-use custody exists')
    rf_recovered_custody()
    originals = rf_inputs()
    rf_sources(staged=True)
    rf_boundary(D29_ROOT)
    if argv == ['--preflight-review-fix']:
        print('M05_COMPLETION_FIX_PREFLIGHT_PASS', RF_SHA)
        return
    rf_switch(originals)
    print('M05_COMPLETION_FIX_SOURCE_SWITCH_PASS_NOT_TASK014', RF_SHA)


# Section: exact slot_empty recovery after spent run47508092399; no replay retry.
CR_SHA = '90165c211c218588b3ca34e69ab4a8b26c4858c9'
CR_ROOT = Path('/opt/omnilyzer/deployment/analytics-app-release-' + CR_SHA)
CR_HANDOFF = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-source-stage-9016-20261205')
CR_REVIEW = Path('/home/omnigpt/repos/omnilyzer-platform/.delivery/m05-pr316-recovery-cutover-9016-20261205/payload')
CR_MANIFEST_SHA = 'bf4bb08305c54e48cb57a89ea70078114f2e37ac75c6e3017833c11e2f2de40f'
CR_CUSTODY = Path('/var/lib/omnilyzer/deployment/.m05-candidate-root-fix-47508092399')
CR_PENDING_SHA = '0cdc280d49bef15766a46aa0dc4d33d1a7ef1822fa3a45e1cf90195f376ae578'
CR_REPLAY_SHA = 'b1240dcaa98ab9888b1aec094d19a08eb59dfd4b0c66a7fe960f2dc53955f688'
CR_REQUEST = '38978f3dd0fe7a0951e08c75da39b78e5b8be9e0e418f9f7c88b0ac6009c3257'
CR_PLAN = (('/etc/omnilyzer/deployment/broker/analytics.json', 'c9d8e234cd696aba0ded18d79539d47b458ee2baa72dbe1079ccd7c77db57034', 'cfcad9381d930443b0445c391335c109530b18b696fde3c799688ccd7e7b6430', 416, 990), ('/etc/omnilyzer/deployment/dev/analytics-executor.json', 'c9d8e234cd696aba0ded18d79539d47b458ee2baa72dbe1079ccd7c77db57034', 'cfcad9381d930443b0445c391335c109530b18b696fde3c799688ccd7e7b6430', 416, 991), ('/etc/systemd/system/omnilyzer-deployment-analytics-executor.service.d/analytics-v2-source.conf', '7c0e37bce250ffcc33c7374675ee50ff7bfcfa806a44b510f47107f7493b27e1', '207f8f199ea713dae0e7edd89a2826a893f8ccab3c611621a46280fab4083f61', 420, 0), ('/etc/systemd/system/omnilyzer-deployment-broker.service.d/analytics-v2-source.conf', '1eb1c3446caefdb7120cf7d3d4fb45e70893bb76a719c7e4141c32ab44eeb5fa', '82c62c976fc6f768ff3cbbcea512f9305ce91e9b4908e631137e7225fad6eb5f', 420, 0))


def cr_prior_custody():
    """Preserve both older recoveries and the completed real270e source switch."""
    rf_recovered_custody()
    parent_trusted(RF_CUSTODY / 'manifest.json')
    st = RF_CUSTODY.lstat()
    expected = {'manifest.json': '9a45684440898e44ce22b8079545a90bfcc76ae4e844d10ef8e5d348013313aa',
                'SOURCE_SWITCH_COMPLETE': '0c5699954aa7b2dce4399d5362e0ad96cd0f1fcc3e043941f3fab14ce988abf9',
                **{'config-before-' + str(i): row[1] for i, row in enumerate(RF_PLAN)}}
    if (not stat.S_ISDIR(st.st_mode)
            or (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) != (0, 0, 0o700)
            or set(os.listdir(RF_CUSTODY)) != set(expected)):
        raise ValueError('candidate root prior switch custody changed')
    for name, digest in expected.items():
        if sha(checked_read(RF_CUSTODY / name, uid=0, gid=0, mode=0o600)) != digest:
            raise ValueError('candidate root prior switch evidence changed')


def cr_inputs():
    """Exactly source SHA/first-install hash and two SHA-root drop-in paths."""
    rows = []
    for name, before, after, mode, gid in CR_PLAN:
        path = Path(name)
        parent_trusted(path)
        old = checked_read(path, uid=0, gid=gid, mode=mode)
        new = checked_read(CR_REVIEW / name.lstrip('/'), uid=1005, gid=1005, mode=0o400)
        if sha(old) != before or sha(new) != after:
            raise ValueError('candidate root config preimage or target changed')
        if name.endswith('.json'):
            a, b = load_json(old), load_json(new)
            if (set(a) != set(b)
                    or {k for k in a if a[k] != b[k]} != {'reviewed_installed_commit', 'source_sha256'}
                    or a['reviewed_installed_commit'] != RF_SHA or b['reviewed_installed_commit'] != CR_SHA
                    or a['expected_workflow_sha'] != BOOT_WORKFLOW or b['expected_workflow_sha'] != BOOT_WORKFLOW
                    or set(a['source_sha256']) != set(b['source_sha256'])
                    or {k for k in a['source_sha256'] if a['source_sha256'][k] != b['source_sha256'][k]}
                    != {'deployment/analytics_first_install.py'}):
                raise ValueError('candidate root authority delta widened')
        elif (old.count(str(RF_ROOT).encode()) != 1
                or new != old.replace(str(RF_ROOT).encode(), str(CR_ROOT).encode())):
            raise ValueError('candidate root unit delta widened')
        rows.append((path, old, new, mode, gid))
    return tuple(rows)


def cr_sources(*, staged):
    """Before importing observers, close/recheck both current and target trees."""
    d29_sources(staged=True, target_sha=RF_SHA, root=RF_ROOT,
                handoff=RF_HANDOFF, manifest_sha=RF_MANIFEST_SHA)
    d29_sources(staged=staged, target_sha=CR_SHA, root=CR_ROOT,
                handoff=CR_HANDOFF, manifest_sha=CR_MANIFEST_SHA)


def cr_live():
    """The exact signed green still serves; old blue was already lawfully removed."""
    code = ('import sys;sys.path.insert(0,' + repr(str(RF_ROOT)) + ');'
            'from deployment.analytics_active_state_review import inspect_analytics_active_state,verify_empty_analytics_candidate_slot;'
            'from deployment.analytics_loopback_guard import _raw_rules;'
            's=inspect_analytics_active_state();'
            'assert s.active_slot=="green" and s.active_image==' + repr(LEGACY_IMAGE) + ';'
            'assert s.active_container_id==' + repr(LEGACY_CONTAINER) + ' and s.active_child_ip=="172.20.0.4";'
            'assert s.candidate_slot=="blue" and s.candidate_container_id is None and s.candidate_probe_present is False;'
            'verify_empty_analytics_candidate_slot("blue");'
            'assert sorted(r["id"] for r in _raw_rules())==[2,3];'
            'print("M05_CR_SIGNED_GREEN_EMPTY_BLUE_PRIVATE_RULES_PASS")')
    r = subprocess.run(('/usr/bin/setpriv', '--reuid', '991', '--regid', '991', '--init-groups', '--no-new-privs',
                        '/opt/omnilyzer/deployment/venv/bin/python', '-I', '-B', '-c', code),
                       capture_output=True, text=True, timeout=30)
    if r.returncode or r.stdout.strip() != 'M05_CR_SIGNED_GREEN_EMPTY_BLUE_PRIVATE_RULES_PASS':
        raise ValueError('candidate root signed route or empty slot changed')


def cr_boundary():
    """Only the actually failed request; no healthy/quiesced generic fallback."""
    for unit, active_state, sub, result in ((BROKER, 'active', 'running', 'success'),
                                          (SOCKET, 'active', 'listening', 'success'),
                                          (EXECUTOR, 'failed', 'failed', 'exit-code')):
        if d29_unit_state(unit) != {'LoadState': 'loaded', 'ActiveState': active_state,
                                   'SubState': sub, 'Result': result}:
            raise ValueError('candidate root incident controller changed')
    loopback = d29_unit_state(D29_LOOPBACK)
    if (loopback['LoadState'] != 'loaded' or loopback['Result'] != 'exit-code'
            or (loopback['ActiveState'], loopback['SubState']) not in
            (('activating', 'auto-restart'), ('failed', 'failed'))):
        raise ValueError('candidate root pending loopback state changed')
    verify_service_selection(str(RF_ROOT))


def cr_main(argv):
    """Reuse the reviewed retirement engine with ONE fixed new incident binding.

    No consumed run is retried. Temporary module bindings are restored even on
    preflight/error; this root-only script is a single, non-threaded process.
    """
    if argv not in (['--preflight-candidate-root-fix'], ['--recover-candidate-root-fix']):
        raise ValueError('candidate root unsupported operation')
    import socket
    if socket.gethostname() != 'omnilyzerdev' or (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0):
        raise PermissionError('candidate root exact DEV root required')
    parent_trusted(OPERATOR)
    if Path(__file__) != OPERATOR:
        raise PermissionError('candidate root operator path changed')
    checked_read(OPERATOR, uid=0, gid=0, mode=0o500, maximum=131072)
    if CR_CUSTODY.exists() or CR_CUSTODY.is_symlink():
        raise ValueError('candidate root one-use custody exists')
    cr_prior_custody()
    originals = cr_inputs()
    cr_sources(staged=True)
    cr_boundary()
    cr_live()
    prior_records, prior_admission = d29_records, d29_selected_admission
    bindings = {'SOURCE': RF_ROOT, 'D29_SHA': CR_SHA, 'D29_ROOT': CR_ROOT,
                'D29_CUSTODY': CR_CUSTODY, 'D29_PENDING_SHA': CR_PENDING_SHA,
                'D29_REPLAY_SHA': CR_REPLAY_SHA, 'D29_REQUEST': CR_REQUEST,
                'd29_records': lambda: prior_records(retirement_phase='slot_empty', spent_run=47508092399),
                'd29_live': cr_live,
                'd29_selected_admission': lambda: prior_admission(source_root=CR_ROOT, source_sha=CR_SHA)}
    previous = {name: globals()[name] for name in bindings}
    try:
        globals().update(bindings)
        pending = d29_records()
        if argv == ['--preflight-candidate-root-fix']:
            print('M05_CANDIDATE_ROOT_FIX_PREFLIGHT_PASS', CR_SHA)
            return
        d29_recover(originals, pending, spent_run=47508092399)
        print('M05_CANDIDATE_ROOT_FIX_RECOVERED_NOT_TASK014', CR_SHA)
    finally:
        globals().update(previous)


def main(argv: list[str]) -> None:
    """Allow only root preflight and one irreversible tracked source cutover."""
    if argv in (["--preflight-candidate-root-fix"], ["--recover-candidate-root-fix"]):
        return cr_main(argv)
    if argv in (["--preflight-review-fix"], ["--switch-review-fix"]):
        return rf_main(argv)
    if argv in (["--preflight-docker29"], ["--recover-docker29"],
                ["--preflight-docker29-resume"], ["--resume-docker29"]):
        return d29_main(argv)
    if argv not in (["--preflight"], ["--switch"], ["--preflight-boot"], ["--switch-boot"]):
        raise ValueError("unsupported operation")
    if (os.getuid(), os.geteuid(), os.getgid(), os.getegid()) != (0, 0, 0, 0):
        raise PermissionError("root required")
    own = OPERATOR.lstat()
    if (
        Path(__file__) != OPERATOR or not stat.S_ISREG(own.st_mode)
        or (own.st_uid, own.st_gid, stat.S_IMODE(own.st_mode), own.st_nlink)
        != (0, 0, 0o500, 1)
    ):
        raise PermissionError("not root-installed reviewed operator")
    if JOURNAL.exists() or JOURNAL.is_symlink():
        raise ValueError("previous transaction exists")
    recovered_boot = argv in (["--preflight-boot"], ["--switch-boot"])
    originals = verify_source_and_inputs(recovered_boot=recovered_boot)
    verify_service_selection(OLD_ROOT)
    if recovered_boot:
        recovered_boot_executor_boundary()
    else:
        existing_failed_executor_boundary()
    stable_legacy_state()
    if argv in (["--preflight"], ["--preflight-boot"]):
        print("M05_CFC_LEGACY_RECOVERY_CUTOVER_PREFLIGHT_PASS", SHA,
              'recovered_boot' if recovered_boot else 'historical_failed_incident')
        return
    cutover(originals, recovered_boot=recovered_boot)
    print("M05_CFC_LEGACY_RECOVERY_CUTOVER_PASS", SHA, "signed_application_version_unchanged")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception:
        print(ERROR, file=sys.stderr)
        raise SystemExit(1)
