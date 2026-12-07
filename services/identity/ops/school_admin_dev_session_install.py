"""File: services/identity/ops/school_admin_dev_session_install.py
Purpose: Provision the approved private DEV Django session store once as DBA.
Related: school_admin_dev_session_hba.py, bff_session_db_prepare.py, M01 runbook.

The entry point requires the original DEV cluster and HBA checksum. Credentials
stay in protected local process input and an inactive root-only environment
fragment. The operator never starts the BFF or changes Keycloak.
"""

import fcntl
import hashlib
import io
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zipfile

# Section: Exact host, source, and migration dependencies.
HOST = "truexdevelopment"
CLUSTER = "/var/lib/postgresql/16/main"
HBA = Path("/etc/postgresql/16/main/pg_hba.conf")
PG_LOG = Path("/var/log/postgresql/postgresql-16-main.log")
PG_SOCKET = "/var/run/postgresql"
PG_USER = "postgres"
PORT = "5432"
WHEEL_WORK_ROOT = Path("/run")
CONFIG = Path("/etc/sumlaude-school-admin-dev")
STATE = CONFIG / "session-db-install"
ENV_FRAGMENT = CONFIG / "identity-session-db.env.pending"
WHEEL_DIR = Path("/home/trusthansen/.local/share/m01-school-admin-dev-candidate-eacd4d33f7c0/wheels")
PLAN_SHA256 = "8716eceac710b69b3d9a8b499182b437596c7b8b4f6ec3dfdfd08ce45ad3140b"
WHEELS = {
    "asgiref-3.13.0-py3-none-any.whl":
        "f9596a2434512686473d50f96ff6207fbba49ae1a785dfac614df4aeb085674d",
    "django-6.1-py3-none-any.whl":
        "6c132cd980c9392b06807d4ca52d72530d631dc65a85d9dacede00a780cefbbe",
    "psycopg-3.3.4-py3-none-any.whl":
        "b6bbc25ccf05c8fad3b061d9db2ef0909a555171b84b07f29458a447253d679a",
    "psycopg_binary-3.3.4-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl":
        "e7510c37550f91a187e3660a8cc50d4b760f8c3b8b2f89ebc5698cd2c7f2c85d",
    "sqlparse-0.6.1-py3-none-any.whl":
        "3be5a72d04c873d690d7c6dedd33d6fae2ef82759881ceec02fc2efd0cba564f",
    "typing_extensions-4.16.0-py3-none-any.whl":
        "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
}
BASE_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
PSQL = ("/usr/lib/postgresql/16/bin/psql", "-X", "-qAt", "-w", "-v", "ON_ERROR_STOP=1")

# Section: DBA migration and credential setup run as the local postgres OS
# account. The app code and service settings are unnecessary for these Django
# apps. The setup process sends only libpq's SCRAM verifier to PostgreSQL.
MIGRATE = r"""
import sys
sys.path.insert(0, sys.argv[1])
from django.conf import settings
database = sys.argv[2]
settings.configure(
    SECRET_KEY="temporary-db-migration-only",
    INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.sessions"],
    DATABASES={"default": {"ENGINE": "django.db.backends.postgresql",
                           "NAME": database, "USER": "postgres",
                           "HOST": "/var/run/postgresql", "PORT": "5432"}},
    DEFAULT_AUTO_FIELD="django.db.models.BigAutoField",
    USE_TZ=True,
)
import django
django.setup()
from django.core.management import call_command
call_command("migrate", interactive=False, verbosity=0)
"""
SET_PASSWORD = r"""
import sys
sys.path.insert(0, sys.argv[1])
import psycopg
from psycopg import sql
role = sys.argv[2]
password = sys.stdin.buffer.read()
with psycopg.connect(host="/var/run/postgresql", port=5432,
                     user="postgres", dbname="postgres", connect_timeout=5) as db:
    db.execute("SET LOCAL log_statement = 'none'")
    db.execute("SET LOCAL log_min_error_statement = 'panic'")
    verifier = db.pgconn.encrypt_password(password, role.encode(), b"scram-sha-256")
    db.execute(sql.SQL("ALTER ROLE {} PASSWORD {}").format(
        sql.Identifier(role), sql.Literal(verifier.decode("ascii"))))
"""


def require(condition, reason):
    """Abort with a fixed message that never contains credentials or SQL output."""
    if not condition:
        raise RuntimeError(reason)


def run(arguments, *, data=None, env=None):
    """Run an exact local command with no inherited connection settings."""
    return subprocess.run(arguments, input=data, text=True, capture_output=True,
                          env=BASE_ENV if env is None else env, cwd="/", timeout=120)


def as_postgres(arguments):
    """Bind administration to the existing local PostgreSQL OS identity."""
    return ("/usr/sbin/runuser", "-u", PG_USER, "--", *arguments)


def dba(sql, database="postgres"):
    """Return controlled query output from the fixed cluster Unix socket."""
    result = run(as_postgres((*PSQL, "-h", PG_SOCKET, "-p", PORT, "-U", PG_USER,
                              "-d", database)), data=sql + "\n")
    require(result.returncode == 0, "DBA command failed")
    return result.stdout.strip()


def proof(sql, expected, why, database="postgres"):
    """Require the expected catalog or session evidence."""
    require(dba(sql, database) == expected, why)


def digest(data):
    """Hash the reviewed bytes without reporting the underlying contents."""
    return hashlib.sha256(data).hexdigest()


def read_input(path, limit):
    """Read a bounded regular file without following a user-staging symlink."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= limit,
                "Invalid staged input file")
        return stream.read(limit + 1)


def load_plan(path):
    """Evaluate only the byte-exact previously reviewed HBA helper."""
    source = read_input(path, 65536)
    require(digest(source) == PLAN_SHA256, "HBA helper checksum mismatch")
    plan = {"__name__": "reviewed_m01_hba_plan"}
    exec(compile(source, "school_admin_dev_session_hba.py", "exec"), plan)
    return plan


def state_file(path, data):
    """Create a new private durable file without overwriting an existing one."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        sync_dir(path.parent)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def sync_dir(path):
    """Make directory entry operations durable."""
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_hba(owner):
    """Read protected regular-file content with its original uid/gid/mode."""
    with os.fdopen(os.open(HBA, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
        meta = os.fstat(stream.fileno())
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
                and (meta.st_uid, meta.st_gid) == owner
                and stat.S_IMODE(meta.st_mode) == 0o640, "Unexpected HBA file custody")
        return stream.read(1024 * 1024 + 1)


def install_hba(old, new, owner):
    """Atomically replace only the exact expected HBA and preserve metadata."""
    fd, name = tempfile.mkstemp(prefix=".m01-session-hba-", dir=HBA.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(new)
            os.fchown(stream.fileno(), *owner)
            os.fchmod(stream.fileno(), 0o640)
            stream.flush()
            os.fsync(stream.fileno())
        require(read_hba(owner) == old, "HBA drifted before replacement")
        os.replace(tmp, HBA)
        sync_dir(HBA.parent)
        require(read_hba(owner) == new, "HBA replacement could not be verified")
    finally:
        tmp.unlink(missing_ok=True)


def preflight(role):
    """Reconfirm the DBA receipt, host and isolated scope before any write."""
    require(os.geteuid() == 0 and socket.gethostname().split(".")[0] == HOST,
            "Requires the local DBA on truexdevelopment")
    meta = CONFIG.lstat()
    require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == meta.st_gid == 0
            and stat.S_IMODE(meta.st_mode) == 0o700, "Unexpected protected config custody")
    require(not os.path.lexists(ENV_FRAGMENT) and not os.path.lexists(CONFIG / "identity.env"),
            "Session credential target already exists")
    proof("SELECT current_setting('server_version_num'),current_setting('data_directory'),"
          "current_setting('hba_file'),current_setting('listen_addresses'),"
          "current_setting('port'), current_user, inet_server_addr() IS NULL, "
          "current_setting('is_superuser');",
          f"160015|{CLUSTER}|{HBA}|localhost|5432|postgres|t|on", "Wrong cluster or DBA")
    proof("SELECT current_setting('password_encryption'),current_setting('log_statement'),"
          "current_setting('log_parameter_max_length'),"
          "current_setting('log_parameter_max_length_on_error'),"
          "current_setting('logging_collector'),current_setting('log_connections'),"
          "current_setting('log_disconnections'),"
          "current_setting('log_error_verbosity') <> 'terse';",
          "scram-sha-256|none|-1|0|off|off|off|t", "Authentication or logging settings drift")
    proof(f"SELECT EXISTS(SELECT FROM pg_roles WHERE rolname='{role}'),"
          f"EXISTS(SELECT FROM pg_database WHERE datname='{role}');",
          "f|f", "Target role or database already exists")
    account = pwd.getpwnam(PG_USER)
    log = PG_LOG.lstat()
    require(stat.S_ISREG(log.st_mode) and log.st_uid == account.pw_uid
            and not log.st_mode & 0o022, "Unexpected PostgreSQL log custody")
    return account.pw_uid, account.pw_gid


def hba_parse(role, rules):
    """Check cardinality, file origin, errors and the first seven rule identities."""
    proof("SELECT count(*), count(*) FILTER(WHERE error IS NOT NULL),"
          f"count(*) FILTER(WHERE file_name IS DISTINCT FROM '{HBA}'),"
          f"count(*) FILTER(WHERE rule_number <= 7 AND user_name = ARRAY['{role}']) "
          "FROM pg_hba_file_rules;",
          f"{rules}|0|0|{7 if rules == 19 else 0}", "Unexpected HBA parser result")


def reload_hba():
    """Wait for the original postmaster to process reload and confirm fresh DBA access."""
    start, configured = dba("SELECT pg_postmaster_start_time(),pg_conf_load_time();").split("|")
    proof("SELECT pg_reload_conf();", "t", "PostgreSQL rejected reload")
    for _ in range(30):
        current_start, current_config = dba(
            "SELECT pg_postmaster_start_time(),pg_conf_load_time();").split("|")
        require(current_start == start, "PostgreSQL restarted during HBA reload")
        if current_config != configured:
            return
        time.sleep(0.2)
    raise RuntimeError("PostgreSQL did not report a configuration reload")


def restore_before_role(plan, role, original, planned, owner):
    """Restore only this operator's exact HBA before it creates the role."""
    current = read_hba(owner)
    if current == original:
        return
    require(current == planned, "HBA drifted; protected backup retained for DBA recovery")
    install_hba(planned, plan["restore_hba"](original, current), owner)
    # A fresh DBA connection can be unavailable if the staged reload failed.
    # The local OS postgres account can signal the exact cluster directly.
    result = run(as_postgres(("/usr/lib/postgresql/16/bin/pg_ctl", "reload", "-D", CLUSTER)))
    require(result.returncode == 0, "Original HBA restored on disk; DBA reload required")
    hba_parse(role, 12)
    print("M01_ORIGINAL_HBA_RESTORED_AND_DBA_ACCESS_VERIFIED", file=sys.stderr)


def wheel_runtime(target):
    """Unpack only the pinned offline Django migration dependencies."""
    for filename, expected in WHEELS.items():
        data = read_input(WHEEL_DIR / filename, 64 * 1024 * 1024)
        require(digest(data) == expected, "Migration wheel checksum mismatch: " + filename)
        with zipfile.ZipFile(io.BytesIO(data)) as wheel:
            for member in wheel.infolist():
                path = Path(member.filename)
                require(not path.is_absolute() and ".." not in path.parts
                        and not stat.S_ISLNK(member.external_attr >> 16),
                        "Unsafe path in migration wheel")
            wheel.extractall(target)
    for path in target.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o644)
    target.chmod(0o755)
    result = run(as_postgres(("/usr/bin/python3", "-I", "-B", "-c",
                              "import sys;sys.path.insert(0,sys.argv[1]);"
                              "import django,psycopg;assert django.get_version()=='6.1' "
                              "and psycopg.__version__=='3.3.4'", str(target))))
    require(result.returncode == 0, "Offline Django migration runtime is unavailable")


def migrate(role, runtime, password):
    """Set the SCRAM verifier, migrate as DBA, and grant only session DML."""
    def python(code, data=None):
        """Run pinned migration code without exposing credentials in process arguments."""
        result = run(as_postgres(("/usr/bin/python3", "-I", "-B", "-c", code,
                                  str(runtime), role)), data=data)
        require(result.returncode == 0, "Django migration or SCRAM verifier setup failed")

    python(SET_PASSWORD, password)
    proof("SELECT NOT rolcanlogin AND rolpassword LIKE 'SCRAM-SHA-256$%' "
          f"FROM pg_authid WHERE rolname='{role}';", "t", "Role is not protected by NOLOGIN and SCRAM")
    python(MIGRATE)
    proof("SELECT tablename,tableowner FROM pg_tables WHERE schemaname='public' ORDER BY 1;",
          "django_content_type|postgres\ndjango_migrations|postgres\ndjango_session|postgres",
          "Unexpected Django tables or owners", role)
    proof("SELECT app,name FROM django_migrations ORDER BY 1,2;",
          "contenttypes|0001_initial\ncontenttypes|0002_remove_content_type_name\nsessions|0001_initial",
          "Unexpected Django migrations", role)
    dba(f"BEGIN; REVOKE ALL ON SCHEMA public FROM PUBLIC; "
        f"GRANT USAGE ON SCHEMA public TO {role}; "
        f"GRANT SELECT, INSERT, UPDATE, DELETE ON public.django_session TO {role}; "
        "COMMIT;", role)
    proof(f"""
SELECT has_database_privilege('{role}', '{role}', 'CONNECT')
AND NOT has_database_privilege('{role}', '{role}', 'CREATE,TEMP')
AND NOT has_schema_privilege('{role}', 'public', 'CREATE')
AND NOT has_table_privilege('{role}', 'public.django_migrations', 'SELECT')
AND NOT has_table_privilege('{role}', 'public.django_content_type', 'SELECT')
AND NOT has_table_privilege('{role}', 'public.django_session', 'TRUNCATE')
AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = '{role}'::regrole);
""", "t", "Runtime role has unexpected privileges", role)


def login(role, host, db, password, sql="SELECT 1;", *, scram=False):
    """Open one fresh, exact runtime connection and never echo its credentials."""
    env = BASE_ENV | {"PGPASSWORD": password, "PGCONNECT_TIMEOUT": "5",
                      "PGSSLMODE": "disable", "PGGSSENCMODE": "disable"}
    if scram:
        env["PGREQUIREAUTH"] = "scram-sha-256"
    return run((*PSQL, "-h", host, "-p", PORT, "-U", role, "-d", db), data=sql, env=env)


def prove_denials(role, password):
    """Require explicit HBA rejection on cross-database TCP and Unix socket."""
    for host, database in (("127.0.0.1", "postgres"), (PG_SOCKET, role)):
        result = login(role, host, database, password)
        require(result.returncode != 0 and "pg_hba.conf rejects connection" in result.stderr,
                "New HBA did not explicitly reject a forbidden transport or database")


def prove_scram_before_login(role):
    """Tie the incorrect-password result to a new log record for HBA line 3."""
    with PG_LOG.open("rb") as stream:
        log = os.fstat(stream.fileno())
        stream.seek(0, os.SEEK_END)
        wrong = secrets.token_urlsafe(48)
        result = login(role, "127.0.0.1", role, wrong, scram=True)
        require(result.returncode != 0 and "password authentication failed" in result.stderr,
                "NOLOGIN probe did not reach the expected SCRAM authentication")
        entries = stream.read(256 * 1024).decode("utf-8", errors="replace")
    current = PG_LOG.stat()
    require((log.st_dev, log.st_ino) == (current.st_dev, current.st_ino), "PostgreSQL log rotated")
    failure = re.escape(f'password authentication failed for user "{role}"')
    matched = re.escape(f'Connection matched file "{HBA}" line 3:')
    require(re.search(failure + r"[^\n]*\n[^\n]*" + matched + r"[^\n]*scram-sha-256", entries),
            "New SCRAM rule was not verified in the PostgreSQL server log")
    prove_denials(role, wrong)


def prove_runtime(role, password):
    """Verify actual fresh login and transactional DML with no test rows left behind."""
    result = login(role, "127.0.0.1", role, password, """
BEGIN;
INSERT INTO public.django_session (session_key, session_data, expire_date)
VALUES ('m01-db-install-test', 'verification-only', now());
UPDATE public.django_session SET session_data='updated' WHERE session_key='m01-db-install-test';
SELECT session_data FROM public.django_session WHERE session_key='m01-db-install-test';
DELETE FROM public.django_session WHERE session_key='m01-db-install-test';
ROLLBACK;
SELECT count(*) FROM public.django_session;
""", scram=True)
    require(result.returncode == 0 and result.stdout.strip() == "updated\n0",
            "Runtime SCRAM or session DML verification failed")
    prove_denials(role, password)


def disable_login(role):
    """Contain failure without dropping data or reverting the role-specific HBA."""
    dba(f"ALTER ROLE {role} NOLOGIN;")
    dba(f"SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename='{role}';")
    proof(f"SELECT NOT rolcanlogin FROM pg_roles WHERE rolname='{role}';", "t",
          "Role NOLOGIN could not be verified")
    proof(f"SELECT count(*) FROM pg_stat_activity WHERE usename='{role}';", "0",
          "A session for the role is still active")


def prepare(plan):
    """Apply the one approved DEV operation and leave a protected recovery receipt."""
    role = plan["SESSION_STORE_NAME"]
    owner = preflight(role)
    original = read_hba(owner)
    planned = plan["prepare_hba"](original)
    hba_parse(role, 12)
    with tempfile.TemporaryDirectory(prefix="m01-migrations-", dir=WHEEL_WORK_ROOT) as directory:
        runtime = Path(directory)
        wheel_runtime(runtime)
        STATE.mkdir(mode=0o700)
        sync_dir(CONFIG)
        state_file(STATE / "pg_hba.conf.original", original)
        state_file(STATE / "plan.txt", f"original_sha256={digest(original)}\n"
                   f"planned_sha256={digest(planned)}\n".encode("ascii"))
        phase = "HBA"
        login_may_be_enabled = False
        try:
            install_hba(original, planned, owner)
            hba_parse(role, 19)
            reload_hba()
            phase = "DATABASE"
            dba(f"CREATE ROLE {role} NOLOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS "
                "NOCREATEDB NOCREATEROLE NOREPLICATION CONNECTION LIMIT 16;")
            dba(f"CREATE DATABASE {role} OWNER postgres ENCODING 'UTF8' TEMPLATE template0 "
                "ALLOW_CONNECTIONS false;")
            dba(f"BEGIN; REVOKE ALL ON DATABASE {role} FROM PUBLIC; "
                f"GRANT CONNECT ON DATABASE {role} TO {role}; "
                f"ALTER DATABASE {role} ALLOW_CONNECTIONS true; COMMIT;")
            password = secrets.token_urlsafe(48)
            phase = "MIGRATION"
            migrate(role, runtime, password)
            phase = "NOLOGIN_PROBES"
            prove_scram_before_login(role)
            phase = "CREDENTIAL_CUSTODY"
            state_file(ENV_FRAGMENT, (
                f"IDENTITY_PG_DATABASE={role}\nIDENTITY_PG_USER={role}\n"
                f"IDENTITY_PG_PASSWORD={password}\nIDENTITY_PG_HOST=127.0.0.1\n"
                f"IDENTITY_PG_PORT={PORT}\n").encode("ascii"))
            phase = "LOGIN_PROBES"
            require(read_hba(owner) == planned, "HBA drifted before enabling LOGIN")
            login_may_be_enabled = True
            dba(f"ALTER ROLE {role} LOGIN;")
            prove_runtime(role, password)
            state_file(STATE / "complete", b"M01_DEV_SESSION_DB_INSTALL_PASS\n")
        except BaseException:
            print(f"M01_DEV_SESSION_DB_HOLD phase={phase}", file=sys.stderr)
            if phase == "HBA":
                restore_before_role(plan, role, original, planned, owner)
            if login_may_be_enabled:
                disable_login(role)
                print("M01_DEV_SESSION_DB_ROLE_NOLOGIN", file=sys.stderr)
            raise
    print(f"original_sha256={digest(original)}")
    print(f"installed_sha256={digest(planned)}")
    print("M01_DEV_SESSION_DB_INSTALL_PASS")


def main():
    """Require the owner-invoked approved apply operation and reviewed helper path."""
    if len(sys.argv) != 3 or sys.argv[1] != "apply":
        print("Usage: school_admin_dev_session_install.py apply <reviewed-helper-path>",
              file=sys.stderr)
        return 2
    try:
        plan = load_plan(Path(sys.argv[2]))
        # The root-only config directory is the existing operator lock scope.
        require(os.geteuid() == 0 and socket.gethostname().split(".")[0] == HOST,
                "Requires the local DBA on truexdevelopment")
        os.umask(0o077)
        lock = os.open(CONFIG, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            prepare(plan)
        finally:
            os.close(lock)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        if type(error) is RuntimeError:
            print(str(error), file=sys.stderr)
        else:
            print(f"M01_DEV_SESSION_DB_HOLD type={type(error).__name__}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
