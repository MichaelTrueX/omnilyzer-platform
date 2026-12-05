"""File: services/identity/ops/keycloak_private_dev_checkpoint.py
Purpose: Plan a local cold rollback checkpoint for the private DEV Keycloak
    PostgreSQL volume, and prove recovery in a disposable volume.
Related: ops/keycloak_private_dev.py, ops/keycloak_prod_recovery.py,
    ops/school_admin_dev_realm.compose.review.yaml and the M01 DEV runbook.
"""
import argparse
import hashlib
import hmac
import json
import os
import shutil
from pathlib import Path, PurePosixPath
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from uuid import uuid4

# Section: Exact provider, custody and executable bindings for persistent DEV.
HOST = "truexdevelopment"
PROJECT = "omnilyzer-keycloak-private-dev"
SOURCE_VOLUME = PROJECT + "_keycloak_data"
COMPOSE = Path("/home/trusthansen/.local/share/omnilyzer-keycloak-private-dev/compose.yaml")
COMPOSE_SHA = "c91f39e7d18e6fe5171f0d4cececd3fe2310fd5a68e16e85fc3af832270215eb"
IMAGE = "postgres@sha256:cf78e76683b9ca8c5733cbbdce6c9262b45b6767934dd0a95e671f9a0fc20685"
IMAGE_ID = "sha256:75f5a96988cdf694a215073c3e9c001b706b371e2f94df3967f2efdec2787f6b"
DOCKER = ["/usr/bin/docker", "--host=unix:///var/run/docker.sock"]
PGDATA = "/var/lib/postgresql/data"
VOLUME_ROOT = Path("/var/lib/docker/volumes")
ARCHIVES = Path("/var/backups/omnilyzer-keycloak-dev")
INSTALLED = Path("/usr/local/libexec/omnilyzer-keycloak-private-dev-checkpoint.py")
BASELINE_REALM = "omnilyzer-dev"
RESTORE_HBA = "local keycloak keycloak trust\n"
RESTORE_SQL = (
    "SELECT current_database() = 'keycloak' AND current_setting('listen_addresses') = '' "
    "AND (SELECT count(*) FROM public.realm WHERE name = 'omnilyzer-dev') = 1"
)

# Section: Fixed commands and provider inspections. Data is kept off the console.
def docker(*args, stdin=None, stdout=subprocess.PIPE, check=True, timeout=25):
    """Call only the local daemon and keep failure output out of the receipt."""
    result = subprocess.run(
        [*DOCKER, *args], stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
        timeout=timeout, env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(Path.home())},
    )
    if check and result.returncode:
        raise RuntimeError(f"Docker operation {args[0]} failed with exit {result.returncode}")
    return result


def sha256(path):
    """Compute an archive or source fingerprint without displaying its contents."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def json_bytes(data):
    """Return stable receipt bytes suitable for exact approval."""
    return (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()


def volume_meta(volume):
    """Read only the daemon metadata for one exact volume."""
    rows = json.loads(docker("volume", "inspect", volume).stdout)
    if len(rows) != 1 or rows[0]["Name"] != volume:
        raise RuntimeError("Unexpected volume identity")
    return rows[0]


def require_unused(volume):
    """Refuse a cold checkpoint while any container can use the volume."""
    consumers = docker("ps", "-aq", "--filter", f"volume={volume}").stdout.strip()
    if consumers:
        raise RuntimeError("Source volume still has a container consumer")


def check_runtime():
    """Verify the exact private host and the already present PostgreSQL image."""
    if socket.gethostname().split(".")[0] != HOST:
        raise RuntimeError("Unexpected DEV host")
    actual = docker("image", "inspect", "--format", "{{.Id}}", IMAGE).stdout.decode().strip()
    if actual != IMAGE_ID:
        raise RuntimeError("PostgreSQL image identity drifted")


def plan():
    """Bind a stopped existing volume and the reviewed configuration without reading PG data."""
    check_runtime()
    if sha256(COMPOSE) != COMPOSE_SHA:
        raise RuntimeError("Existing provider Compose bytes differ from the reviewed baseline")
    meta = volume_meta(SOURCE_VOLUME)
    if (meta["Driver"] != "local" or meta.get("Options")
            or (meta.get("Labels") or {}).get("com.docker.compose.project") != PROJECT
            or not meta.get("CreatedAt")):
        raise RuntimeError("Provider volume driver, label or creation identity drifted")
    require_unused(SOURCE_VOLUME)
    read_only_mount(meta)
    return {
        "scope": "one local cold Keycloak checkpoint and isolated restore",
        "host": HOST,
        "volume": SOURCE_VOLUME,
        "volume_created": meta["CreatedAt"],
        "volume_mountpoint": meta["Mountpoint"],
        "compose_sha256": COMPOSE_SHA,
        "postgres_image": IMAGE,
        "postgres_image_id": IMAGE_ID,
        "operator_sha256": sha256(Path(__file__)),
        "backup_root": str(ARCHIVES),
    }


def read_only_mount(meta):
    """Use an existing local mountpoint so Docker cannot recreate a missing source volume."""
    volume = meta["Name"]
    expected = VOLUME_ROOT / volume / "_data"
    if (not volume or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for char in volume)
            or meta["Driver"] != "local" or meta.get("Options") or meta["Mountpoint"] != str(expected)):
        raise RuntimeError("Unexpected local volume mountpoint")
    return f"type=bind,src={expected},dst={PGDATA},readonly"


def scratch_mount(volume):
    """Attach only the disposable writable target without image copy-up."""
    return f"type=volume,src={volume},dst={PGDATA},volume-nocopy"


# Section: Shared cold capture and disposable restore verification.
def require_clean_shutdown(meta):
    """Use the matching native tool against a read-only mount without network access."""
    output = docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                    "--user", "70:70", "--mount", read_only_mount(meta),
                    "--entrypoint", "pg_controldata", IMAGE, PGDATA).stdout.decode()
    states = [line.split(":", 1)[1].strip() for line in output.splitlines()
              if line.startswith("Database cluster state:")]
    if states != ["shut down"]:
        raise RuntimeError("PostgreSQL does not show a clean shutdown")


def verify_archive_members(archive):
    """Accept only ordinary PostgreSQL paths before loading a fresh Docker volume."""
    names = set()
    with tarfile.open(archive, "r:") as data:
        for member in data:
            name = PurePosixPath(member.name)
            if (name.is_absolute() or ".." in name.parts or name in names
                    or not (member.isfile() or member.isdir())):
                raise RuntimeError("Archive has an unsupported or unsafe member")
            names.add(name)
    required = {"PG_VERSION", "global/pg_control", "pg_wal", "pg_xact", "base"}
    if not all(PurePosixPath(name) in names for name in required):
        raise RuntimeError("Archive is missing part of the PostgreSQL cluster")


def make_scratch_volume():
    """Create a new named scratch volume for this checkpoint process only."""
    name = "m01-kc-checkpoint-qa-" + uuid4().hex
    created = docker("volume", "create", "--label", "purpose=m01-keycloak-checkpoint-qa", name)
    if created.stdout.decode().strip() != name:
        raise RuntimeError("Unexpected scratch volume name")
    return name


def wait_postgres(container):
    """Wait for the private Unix-socket server without passing credentials."""
    for _ in range(60):
        process = docker("exec", container, "cat", "/proc/1/comm", check=False, timeout=5)
        if process.stdout.strip() != b"postgres":
            time.sleep(0.25)
            continue
        result = docker("exec", "--user", "70:70", container, "pg_isready", "-q",
                        "-h", "/var/run/postgresql", "-U", "keycloak", "-d", "keycloak", check=False, timeout=5)
        if not result.returncode:
            return
        time.sleep(0.25)
    raise RuntimeError("Scratch PostgreSQL did not become ready")


def start_test(name, *args):
    """Create before starting so a launch timeout still has a cleanup identity."""
    docker("create", "--name", name, "--pull", "never", "--network", "none", *args)
    docker("start", name)


def test_names():
    """Require a successful daemon read to establish whether a test container remains."""
    output = docker("ps", "-a", "--format", "{{.Names}}").stdout
    return output.decode().splitlines()


def stop_test(name):
    """Remove only the named scratch container, including after a launch timeout."""
    if name in test_names():
        docker("stop", "--time", "8", name, check=False)
        docker("rm", "-f", name)
    if name in test_names():
        raise RuntimeError("A tracked test container requires cleanup")


def restore_verify(archive):
    """Recover the archive to a fresh networkless volume and validate the original realm."""
    verify_archive_members(archive)
    scratch = make_scratch_volume()
    container = scratch + "-restore"
    try:
        with archive.open("rb") as stream:
            docker("run", "--rm", "--pull", "never", "--network", "none", "-i",
                   "--mount", scratch_mount(scratch), "--entrypoint", "tar", IMAGE,
                   "-xpf", "-", "-C", PGDATA, stdin=stream, timeout=120)
        require_clean_shutdown(volume_meta(scratch))
        # This HBA applies to the disposable Unix-socket process only.
        native = (
            "umask 077; printf '%s' \"$1\" > /tmp/m01-restore-hba.conf; "
            "exec postgres -D /var/lib/postgresql/data -c listen_addresses= "
            "-c unix_socket_directories=/var/run/postgresql -c hba_file=/tmp/m01-restore-hba.conf "
            "-c logging_collector=off -c log_statement=none -c log_min_error_statement=panic"
        )
        start_test(container, "--user", "70:70", "--mount", scratch_mount(scratch),
                   "--entrypoint", "sh", IMAGE, "-ec", native, "m01-restore", RESTORE_HBA)
        wait_postgres(container)
        result = docker("exec", "--user", "70:70", container, "psql", "-XAtw", "-h", "/var/run/postgresql",
                        "-U", "keycloak", "-d", "keycloak", "-v", "ON_ERROR_STOP=1",
                        "-c", RESTORE_SQL).stdout.strip()
        if result != b"t":
            raise RuntimeError("Restored Keycloak database or original realm did not verify")
    finally:
        stop_test(container)
        docker("volume", "rm", scratch)


def checkpoint(volume, folder, *, approved_scope=None):
    """Archive a cold source read-only and validate a real PostgreSQL restore."""
    require_unused(volume)
    meta = volume_meta(volume)
    if approved_scope is not None and (
        meta["CreatedAt"] != approved_scope["volume_created"]
        or meta["Mountpoint"] != approved_scope["volume_mountpoint"]
        or plan() != approved_scope
    ):
        raise RuntimeError("Approved source volume or configuration changed before capture")
    require_clean_shutdown(meta)
    archive = folder / "keycloak-pgdata.tar"
    with archive.open("xb") as stream:
        docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only",
               "--user", "70:70", "--mount", read_only_mount(meta), "--entrypoint", "tar",
               IMAGE, "-cf", "-", "-C", PGDATA, ".", stdout=stream, timeout=120)
        stream.flush()
        os.fsync(stream.fileno())
    require_unused(volume)
    if volume_meta(volume) != meta:
        raise RuntimeError("Source volume metadata changed while archiving")
    require_clean_shutdown(meta)
    before = sha256(archive)
    restore_verify(archive)
    if sha256(archive) != before:
        raise RuntimeError("Checkpoint archive changed during restore verification")
    require_unused(volume)
    if volume_meta(volume) != meta:
        raise RuntimeError("Source volume metadata changed during restore verification")
    return before


# Section: Separate synthetic rehearsal and locally approved persistent capture.
def rehearse():
    """Exercise the same cold-checkpoint path using a disposable database."""
    check_runtime()
    volume = make_scratch_volume()
    container = volume + "-seed"
    try:
        start_test(container, "--mount", scratch_mount(volume), "-e", "POSTGRES_HOST_AUTH_METHOD=trust",
                   "-e", "POSTGRES_USER=keycloak", "-e", "POSTGRES_DB=keycloak",
                   IMAGE, "-c", "listen_addresses=")
        wait_postgres(container)
        docker("exec", "--user", "70:70", container, "psql", "-Xw", "-h", "/var/run/postgresql", "-U",
               "keycloak", "-d", "keycloak", "-v", "ON_ERROR_STOP=1", "-c",
               f"CREATE TABLE realm (name text); INSERT INTO realm VALUES ('{BASELINE_REALM}')")
        try:
            require_unused(volume)
        except RuntimeError as error:
            if "container consumer" not in str(error):
                raise
        else:
            raise RuntimeError("An in-use source volume was accepted")
        stop_test(container)
        with tempfile.TemporaryDirectory(prefix="m01-checkpoint-qa-") as directory:
            digest = checkpoint(volume, Path(directory))
            print("M01_PRIVATE_DEV_COLD_CHECKPOINT_REHEARSAL_PASS sha256=" + digest)
    finally:
        stop_test(container)
        docker("volume", "rm", volume)


def require_restore_space(approved_scope):
    """Recheck the approved source before measuring headroom for archive and restore."""
    meta = volume_meta(SOURCE_VOLUME)
    if (meta["CreatedAt"] != approved_scope["volume_created"]
            or meta["Mountpoint"] != approved_scope["volume_mountpoint"]
            or plan() != approved_scope):
        raise RuntimeError("Approved source volume or configuration changed before sizing")
    measure = docker("run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                     "--user", "70:70", "--mount", read_only_mount(meta),
                     "--entrypoint", "du", IMAGE, "-sk", PGDATA, timeout=60).stdout.split()
    source_bytes = int(measure[0]) * 1024
    docker_root = Path(docker("info", "--format", "{{.DockerRootDir}}").stdout.decode().strip())
    required = source_bytes * 3 + 64 * 1024**2
    for directory in (ARCHIVES, docker_root):
        if shutil.disk_usage(directory).free < required:
            raise RuntimeError("Insufficient local space for the archive and restore test")


def sync_directory(path):
    """Flush a local directory after publishing the verified checkpoint receipt."""
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def publish_verified(folder, evidence):
    """Publish a complete receipt only after durable backup and restore validation."""
    sync_directory(folder)
    sync_directory(folder.parent)
    sync_directory(folder.parent.parent)
    pending = folder / ".verified.pending"
    verified = folder / "verified.json"
    with pending.open("xb") as receipt:
        receipt.write(json_bytes(evidence))
        receipt.flush()
        os.fsync(receipt.fileno())
    os.link(pending, verified, follow_symlinks=False)
    try:
        pending.unlink()
        sync_directory(folder)
    except OSError:
        verified.unlink()
        sync_directory(folder)
        raise


def capture(approval):
    """Require an approved exact plan and installed root custody before reading DEV data."""
    module = Path(__file__)
    info = module.lstat()
    if (os.geteuid() != 0 or module != INSTALLED or not stat.S_ISREG(info.st_mode)
            or module.resolve() != INSTALLED or info.st_uid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) not in (0o400, 0o500)):
        raise RuntimeError("Persistent capture requires the reviewed root-only installed operator")
    scope = plan()
    digest = hashlib.sha256(json_bytes(scope)).hexdigest()
    if not hmac.compare_digest(approval, digest):
        raise RuntimeError("Exact owner-approved checkpoint plan SHA256 required")
    ARCHIVES.mkdir(mode=0o700, exist_ok=True)
    info = ARCHIVES.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError("Checkpoint directory is not root-only")
    require_restore_space(scope)
    run_directory = ARCHIVES / digest
    run_directory.mkdir(mode=0o700)
    backup = checkpoint(SOURCE_VOLUME, run_directory, approved_scope=scope)
    publish_verified(run_directory, {**scope, "plan_sha256": digest, "archive_sha256": backup,
                                     "restored_legacy_realm": BASELINE_REALM})
    print(f"M01_PRIVATE_DEV_COLD_CHECKPOINT_VERIFIED plan={digest} archive={backup}")


def main():
    """Keep read-only planning, synthetic rehearsal and authorized capture separate."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("plan")
    commands.add_parser("rehearse")
    commands.add_parser("capture").add_argument("--approved-plan-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.action == "plan":
        result = json_bytes(plan())
        print(result.decode().rstrip())
        print("M01_CHECKPOINT_PLAN_SHA256=" + hashlib.sha256(result).hexdigest())
    elif args.action == "rehearse":
        rehearse()
    else:
        capture(args.approved_plan_sha256)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"M01_CHECKPOINT_HOLD {error}", file=sys.stderr)
        sys.exit(2)
