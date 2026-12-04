"""File: services/identity/tests/run_school_admin_pg16.py
Purpose: Execute the M01 school-admin boundary on disposable PostgreSQL 16 with
    real restricted connections, original SQL110 operations, row-lock races and
    a separate real Django session database. All people, schools and keys are
    synthetic. This is reduced-schema source QA, not production-schema parity.
Related: identity_bff/{school_admin,school_admin_views,views}.py,
    tests/test_school_admin.py; SHSLearningStudio PR389 at
    309626ca67cc1fa0b918fa49bb5a85d555a2d555 (exact administrator block of SQL116).

Run with the identity requirements installed:
    python services/identity/tests/run_school_admin_pg16.py \
        --postgres-bin /absolute/extracted/postgresql/16/bin \
        --source-root /absolute/pinned/SHSLearningStudio/source

Only an unprivileged omnilyzerdev process may start this harness. It creates
and removes its own private cluster inside this checkout's .qa directory.
Only the session-store qualification additionally binds a disposable IPv4
loopback socket for the restricted SCRAM role.
Existing databases, host services and protected S03 operator scripts are unused.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

import psycopg
from psycopg.conninfo import make_conninfo
from psycopg import sql as pgsql
from cryptography.fernet import Fernet

# Section: Exact upstream bytes and synthetic identities used by this test only.
REPO = Path(__file__).resolve().parents[3]
IDENTITY = REPO / "services/identity"
SOURCE_PINS = {
    "backend/migrations/109_sumlaude_independent_curriculum_pathways.sql":
        "a32aa87ae51fb69b2cae4764dcbac1a7d9bfff7a",
    "backend/migrations/110_sumlaude_curriculum_school_adoption_and_api.sql":
        "b821d6998a28c8ea8d027a78fcd287ee94b31003",
    "scripts/qa/s03-curriculum-schema-draft-pg16.sql":
        "4cd04393deaf168e07f5e2681518c2934c32895d",
    "backend/migrations/116_sumlaude_dedicated_curriculum_preview.sql":
        "397b2880c3e64944a7779c21b39875351dca09dc",
}
ISSUER = "https://login.omnilyzer.ai/realms/omnilyzer"
ORIGIN = "https://app.sumlaude.com"
ORG = "11111111-1111-4111-8111-111111111111"
PROGRAM = "33333333-3333-4333-8333-333333333333"
OTHER_ORG = "22222222-2222-4222-8222-222222222222"
OTHER_PROGRAM = "44444444-4444-4444-8444-444444444444"
EDITION = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
ENROLLMENT = "a3333333-3333-4333-8333-333333333333"
LOCK_SQL = ("SELECT sumlaude_auth.resolve_school_admin_session"
            "(%s,%s,%s,%s::uuid,%s::uuid)")
WRAPPERS = (
    "public.sumlaude_curriculum_api_school_status(integer,uuid,uuid,text)",
    "public.sumlaude_curriculum_api_create_overlay(integer,uuid,uuid,uuid,text,text)",
    "public.sumlaude_curriculum_api_publish_overlay(integer,uuid,uuid,uuid,text,text,text)",
    "public.sumlaude_curriculum_api_adopt(integer,uuid,uuid,uuid,uuid,uuid,text)",
    "public.sumlaude_curriculum_api_upgrade(integer,uuid,uuid,uuid,uuid,text)",
)
# Section: Exact private session-store access contract for disposable QA.
# The real host HBA still requires owner/DBA review and separate approval.
SESSION_STORE_NAME = "m01_school_admin_dev_identity"
SESSION_STORE_HBA = (
    f"local all {SESSION_STORE_NAME} reject\n"
    f"local replication {SESSION_STORE_NAME} reject\n"
    f"host {SESSION_STORE_NAME} {SESSION_STORE_NAME} 127.0.0.1/32 scram-sha-256\n"
    f"host all {SESSION_STORE_NAME} 0.0.0.0/0 reject\n"
    f"host all {SESSION_STORE_NAME} ::/0 reject\n"
    f"host replication {SESSION_STORE_NAME} 0.0.0.0/0 reject\n"
    f"host replication {SESSION_STORE_NAME} ::/0 reject\n"
)
admin = None
settings = None
override_settings = None


def command(arguments, **kwargs):
    """Run a bounded local test command and retain failure output without hiding it."""
    result = subprocess.run(arguments, text=True, capture_output=True, timeout=40, **kwargs)
    if result.returncode:
        raise RuntimeError("Test command failed:\n" + result.stdout + result.stderr)
    return result.stdout


def checked_sources(root):
    """Verify whole Git blob identities before extracting any fixture or migration."""
    result = {}
    for relative, expected in SOURCE_PINS.items():
        data = (root / relative).read_bytes()
        actual = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if actual != expected:
            raise RuntimeError("Pinned source mismatch: " + relative)
        print("SOURCE", relative, actual, hashlib.sha256(data).hexdigest(), flush=True)
        result[relative] = data.decode("utf-8")
    return result


@contextmanager
def cluster(pg_bin, *, session_store_tcp=False):
    """Track the exact disposable postmaster, with loopback only for session QA."""
    if os.getuid() == 0 or socket.gethostname().split(".")[0] != "omnilyzerdev":
        raise RuntimeError("Only unprivileged authorized omnilyzerdev source QA is allowed")
    # Never allow inherited libpq settings to redirect disposable test writes.
    for key in tuple(os.environ):
        if key.startswith("PG"):
            del os.environ[key]
    version = command([str(pg_bin / "postgres"), "--version"]).split()
    if version[:3] != ["postgres", "(PostgreSQL)", "16.15"]:
        raise RuntimeError("The reviewed PostgreSQL 16.15 runtime is required")
    scratch = REPO / ".qa"
    scratch.mkdir(mode=0o700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid != os.getuid():
        raise RuntimeError("Private owned scratch directory required")
    os.chmod(scratch, 0o700)
    root = Path(tempfile.mkdtemp(prefix="apg_", dir=scratch))
    data, sock = root / "data", root / "sock"
    process = None
    ready = False
    cleanup = False
    try:
        sock.mkdir(mode=0o700)
        # PostgreSQL config quoting and socket-directory list syntax differ;
        # accept only the existing simple local path alphabet before initdb.
        if not all(char.isascii() and (char.isalnum() or char in "/._-") for char in str(sock)):
            raise RuntimeError("Unsupported character in disposable socket path")
        if len(str(sock).encode()) + 16 >= 108:
            raise RuntimeError("Unix socket path is too long")
        port = 50000 + secrets.randbelow(10000)
        listen = ""
        if session_store_tcp:
            # Reserve a local ephemeral candidate. PostgreSQL itself refuses
            # an unavailable binding; private-socket identity checks below
            # precede every TCP probe. Never choose the live port 5432.
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            if port == 5432:
                raise RuntimeError("Disposable TCP port overlaps host database")
            listen = "127.0.0.1"
        command([str(pg_bin / "initdb"), "-D", str(data), "-U", "postgres",
                 "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8"])
        if session_store_tcp:
            # Deliberately allow normal loopback SCRAM for an unrelated
            # synthetic login after the exact role-specific guard. This
            # proves cross-database denial is not merely a blanket rejection.
            hba = data / "pg_hba.conf"
            hba.write_text(SESSION_STORE_HBA +
                           "host all all 127.0.0.1/32 scram-sha-256\n" +
                           hba.read_text())
        with (data / "postgresql.conf").open("a") as stream:
            stream.write(f"\nlisten_addresses='{listen}'\nunix_socket_permissions=0700\n"
                         f"unix_socket_directories='{sock}'\nport={port}\n"
                         "max_connections=30\nshared_buffers='16MB'\nlog_min_messages=warning\n")
            if session_store_tcp:
                stream.write("password_encryption='scram-sha-256'\n"
                             "log_statement='none'\nlog_min_error_statement=panic\n"
                             "log_parameter_max_length=0\nlog_parameter_max_length_on_error=0\n")
        # Retain the launched process even if readiness never succeeds.
        with (root / "server.log").open("wb") as log:
            process = subprocess.Popen([str(pg_bin / "postgres"), "-D", str(data)],
                                       stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError("Disposable postmaster exited during startup")
            probe = subprocess.run([str(pg_bin / "pg_isready"), "-h", str(sock),
                                    "-p", str(port), "-U", "postgres", "-d", "postgres", "-t", "1"],
                                   capture_output=True, timeout=3)
            if probe.returncode == 0:
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            raise RuntimeError("Disposable PostgreSQL readiness timeout")
        runtime = Runtime(root, pg_bin, sock, port)
        runtime.session_store_tcp = session_store_tcp
        with psycopg.connect(runtime.dsn("postgres", "postgres"), autocommit=True) as db:
            if db.execute("SELECT inet_server_addr() IS NULL, current_setting('data_directory'), "
                          "current_setting('port'), current_setting('listen_addresses')").fetchone() != (
                              True, str(data), str(port), listen):
                raise RuntimeError("Unexpected disposable database transport or identity")
            db.execute("CREATE DATABASE sumlaude_learning")
            db.execute("CREATE DATABASE m01_identity")
        print("POSTGRES", "16.15", "private-loopback" if session_store_tcp else "socket-only",
              "uid=" + str(os.getuid()), flush=True)
        yield runtime
        cleanup = runtime.tests_passed
    finally:
        try:
            if "django.db" in sys.modules:
                from django.db import connections
                connections.close_all()
        finally:
            if process is not None:
                try:
                    if process.poll() is None:
                        process.send_signal(signal.SIGINT)
                        process.wait(timeout=15)
                    if process.returncode != 0:
                        raise RuntimeError("Disposable postmaster stopped abnormally")
                    print("DISPOSABLE_CLUSTER_STOPPED", flush=True)
                except (OSError, RuntimeError, subprocess.TimeoutExpired):
                    # Retain diagnostics and never delete a possibly live cluster.
                    print("DISPOSABLE_CLUSTER_DIAGNOSTICS_RETAINED", root, flush=True)
                    raise
            if cleanup or process is None:
                shutil.rmtree(root)
            else:
                print("DISPOSABLE_CLUSTER_DIAGNOSTICS_RETAINED", root, flush=True)


class Runtime:
    """Keep synthetic connection metadata and exact fixture preparation in one test scope."""

    def __init__(self, root, pg_bin, sock, port):
        """Retain paths only; no real service or credential is discovered."""
        self.root, self.pg_bin, self.sock, self.port = root, pg_bin, sock, port
        self.key = secrets.token_bytes(32)
        self.actor = 20000
        self.tests_passed = False

    def dsn(self, user="postgres", database="sumlaude_learning"):
        """Build a private local synthetic DSN with an identifiable test application."""
        return make_conninfo(host=str(self.sock), port=self.port, dbname=database,
                             user=user, connect_timeout=5, application_name="m01_qa_" + user)

    def sql(self, sql, params=(), database="sumlaude_learning"):
        """Execute fixture-owner SQL only against this newly created disposable cluster."""
        with psycopg.connect(self.dsn(database=database), autocommit=True) as db:
            cursor = db.execute(sql, params if params else None)
            return cursor.fetchall() if cursor.description else []

    def psql(self, path, cwd):
        """Load original psql fixture syntax without changing its source or host guards."""
        return command([str(self.pg_bin / "psql"), self.dsn(), "-X", "-v",
                        "ON_ERROR_STOP=1", "-f", str(path)], cwd=cwd)

    def prepare(self, sources):
        """Load SQL109/110 and exact S03 SQL116 admin block in the reduced fixture."""
        stage = self.root / "source"
        (stage / "backend/migrations").mkdir(parents=True)
        for number in ("109", "110"):
            name = next(path for path in sources if path.startswith("backend/migrations/" + number))
            up = sources[name].split("-- Down Migration", 1)[0]
            (stage / name.replace(".sql", ".up-only.sql")).write_text(up)
        fixture = stage / "fixture.sql"
        fixture.write_text(sources["scripts/qa/s03-curriculum-schema-draft-pg16.sql"])
        self.psql(fixture, stage)
        self.sql("""
            REVOKE ALL PRIVILEGES ON DATABASE sumlaude_learning FROM PUBLIC;
            CREATE SCHEMA sumlaude_auth;
            CREATE SCHEMA sumlaude_private;
            REVOKE ALL ON SCHEMA sumlaude_auth,sumlaude_private FROM PUBLIC;
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            ALTER TABLE users ADD COLUMN email_verified boolean DEFAULT true;
            ALTER TABLE users ADD COLUMN account_status text DEFAULT 'active';
            ALTER TABLE users ENABLE ROW LEVEL SECURITY;
            ALTER TABLE users FORCE ROW LEVEL SECURITY;
            ALTER TABLE valoria_organizations ALTER COLUMN status SET NOT NULL;
            ALTER TABLE valoria_programs ALTER COLUMN status SET NOT NULL;
            ALTER TABLE valoria_memberships ALTER COLUMN organization_id SET NOT NULL;
            ALTER TABLE valoria_memberships ALTER COLUMN user_id SET NOT NULL;
            ALTER TABLE valoria_memberships ALTER COLUMN role SET NOT NULL;
            ALTER TABLE valoria_memberships ALTER COLUMN status SET NOT NULL;
        """)
        for role in ("sumlaude_app", "sumlaude_identity_issuer",
                     "m01_admin_other", "m01_admin_operations", "m01_identity_runtime"):
            self.sql("CREATE ROLE " + role + " LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS "
                     "NOCREATEDB NOCREATEROLE NOREPLICATION")
            self.sql("GRANT CONNECT ON DATABASE sumlaude_learning TO " + role)
        # The old reduced fixture selects shs_app at SQL110 time. This legacy
        # NOLOGIN fixture role is not the CURRENT35 runtime; remove its five
        # old grants so the fixture reflects the dedicated standalone model.
        for signature in WRAPPERS:
            self.sql("REVOKE EXECUTE ON FUNCTION " + signature + " FROM shs_app")
        # Test the actual administrator definitions, not copied/reimplemented
        # stubs. S03 already tests full CURRENT35 and the learner part of 111.
        migration = sources["backend/migrations/116_sumlaude_dedicated_curriculum_preview.sql"]
        block = migration[migration.index("-- Separate NOLOGIN capability for future M01 school administration."):
                          migration.index("-- Down Migration")]
        candidate = stage / "116-exact-admin-block.sql"
        candidate.write_text(block)
        print("S03_ADMIN_BLOCK_SHA256", hashlib.sha256(candidate.read_bytes()).hexdigest(), flush=True)
        self.psql(candidate, stage)
        self.sql("""
            GRANT sumlaude_curriculum_admin_api TO m01_admin_operations,m01_admin_other;
        """)
        self.sql("INSERT INTO public.sumlaude_curriculum_api_keys(id,secret) VALUES(1,%s)",
                 (self.key,))
        self.sql("""
            INSERT INTO valoria_program_enrollments
              (id,user_id,organization_id,program_id,status) VALUES(%s,10001,%s,%s,'active')
        """, (ENROLLMENT, ORG, PROGRAM))
        self.sql("""
            REVOKE ALL PRIVILEGES ON DATABASE m01_identity FROM PUBLIC;
            GRANT CONNECT ON DATABASE m01_identity TO m01_identity_runtime;
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            CREATE TABLE django_session(
              session_key varchar(40) PRIMARY KEY,session_data text NOT NULL,
              expire_date timestamptz NOT NULL);
            CREATE INDEX django_session_expiry ON django_session(expire_date);
            GRANT USAGE ON SCHEMA public TO m01_identity_runtime;
            GRANT SELECT,INSERT,UPDATE,DELETE ON django_session TO m01_identity_runtime;
        """, database="m01_identity")
        self.configure_django()

    def configure_django(self):
        """Configure the real Django session backend with test-only values and no provider calls."""
        global admin, settings, override_settings
        os.environ.update({
            "DJANGO_SETTINGS_MODULE": "config.settings",
            "DJANGO_SECRET_KEY": "synthetic_" + secrets.token_hex(32),
            "TOKEN_FERNET_KEY": Fernet.generate_key().decode(),
            "PRODUCT_ORIGIN": ORIGIN, "OIDC_ISSUER": ISSUER,
            "OIDC_CLIENT_ID": "synthetic-admin-qa", "OIDC_CLIENT_SECRET": "synthetic-only",
            "SUMLAUDE_ISSUER_DSN": "postgresql://unused",
            "IDENTITY_PG_DATABASE": "m01_identity",
            "IDENTITY_PG_USER": "m01_identity_runtime",
            "IDENTITY_PG_PASSWORD": "unused-private-local-socket",
            "IDENTITY_PG_HOST": str(self.sock), "IDENTITY_PG_PORT": str(self.port),
            "SUMLAUDE_SCHOOL_ADMIN_ENABLED": "1",
            "SUMLAUDE_SCHOOL_ADMIN_DSN": self.dsn("m01_admin_operations"),
            "SUMLAUDE_SCHOOL_ADMIN_KEY_HEX": self.key.hex(),
        })
        sys.path.insert(0, str(IDENTITY))
        import django
        django.setup()
        from django.conf import settings as configured
        from django.test import override_settings as overrides
        from identity_bff import school_admin
        admin, settings, override_settings = school_admin, configured, overrides

    def principal(self, legacy=False):
        """Create one synthetic real administrator with no learner enrollment or admission."""
        self.actor += 1
        actor = self.actor
        subject = f"opaque:school-admin/{actor}/full-subject-\u00e6"
        member = str(uuid.uuid4())
        self.sql("INSERT INTO users(id,is_active,email_verified,account_status) "
                 "VALUES(%s,true,true,'active')", (actor,))
        self.sql("INSERT INTO valoria_memberships(id,organization_id,user_id,role,status) "
                 "VALUES(%s,%s,%s,%s,'active')",
                 (member, ORG, actor, "learner" if legacy else "organization_admin"))
        if legacy:
            self.sql("INSERT INTO valoria_membership_roles(membership_id,role) "
                     "VALUES(%s,'organization_admin')", (member,))
        self.sql("""INSERT INTO sumlaude_private.school_admin_identity_links
          (actor,issuer,subject,adult_status,adult_declared_at,evidence_ref,expires_at)
          VALUES(%s,%s,%s,'declared_adult',clock_timestamp()-interval '1 second',
                 'synthetic:reviewed-adult',clock_timestamp()+interval '1 hour')""",
                 (actor, ISSUER, subject))
        return {"issuer": ISSUER, "sub": subject}, actor, member


class SchoolAdminPostgresTests(unittest.TestCase):
    """Exercise actual new Python/SQL with original curriculum HMAC and receipt behavior."""
    runtime = None

    def setUp(self):
        """Give each test an independent synthetic principal and short-lived capability."""
        self.principal, self.actor, self.membership = self.runtime.principal()
        self.context = admin.issue(self.principal, ORG, PROGRAM, ORIGIN, int(time.time()) + 600)

    def run_action(self, action, context=None, principal=None):
        """Call the actual Python transaction adapter; no database call is mocked."""
        return admin.execute(principal or self.principal, context or self.context,
                             ORG, PROGRAM, ORIGIN, action)

    def create_request(self):
        """Give every logical create request a stable independent retry identifier."""
        return {"action": "create", "editionId": EDITION,
                "operationId": str(uuid.uuid4()), "changes": []}

    def scope(self, context=None, principal=None):
        """Build the exact private resolver arguments for direct SQL negative probes."""
        context, principal = context or self.context, principal or self.principal
        return (context["digest"], principal["issuer"], principal["sub"], ORG, PROGRAM)

    def assert_denied(self, function):
        """Assert authorization/configuration denial without accepting arbitrary exceptions."""
        with self.assertRaises((admin.AdminDenied, admin.AdminUnavailable)):
            function()

    def effect_counts(self, operation_id):
        """Read owner-only synthetic receipt/overlay/audit effects for one nonce."""
        rows = self.runtime.sql("""
            SELECT count(r.*),count(o.*),count(a.*)
            FROM public.sumlaude_curriculum_create_receipts r
            LEFT JOIN public.sumlaude_school_curriculum_overlays o ON o.id=r.overlay_id
            LEFT JOIN public.valoria_administration_audit a
              ON a.entity_id=o.id::text AND a.action='curriculum.overlay.draft'
            WHERE r.nonce=%s
        """, (operation_id.replace("-", ""),))
        return rows[0]

    def scope_effect_counts(self):
        """Count all scoped overlays and independent audit rows, including orphans."""
        return self.runtime.sql("""
            SELECT (SELECT count(*) FROM public.sumlaude_school_curriculum_overlays
                    WHERE organization_id=%s AND program_id=%s),
                   (SELECT count(*) FROM public.valoria_administration_audit
                    WHERE organization_id=%s AND action='curriculum.overlay.draft')
        """, (ORG, PROGRAM, ORG))[0]

    def test_all_five_operations_without_learner_admission(self):
        """A full opaque subject authorizes through actual school membership alone."""
        self.assertEqual(self.runtime.sql("SELECT count(*) FROM valoria_program_enrollments "
                                         "WHERE user_id=%s", (self.actor,))[0][0], 0)
        self.assertIn("activeAdoption", self.run_action({"action": "status"}))
        request = self.create_request()
        created = self.run_action(request)
        self.assertEqual(self.run_action(request), created)
        self.assertEqual(self.effect_counts(request["operationId"]), (1, 1, 1))
        overlay = next(item for item in self.run_action({"action": "status"})["overlays"]
                       if item["id"] == created["id"])
        publication = {"action": "publish", "overlayId": created["id"],
                       "sourceSha256": overlay["candidateSha256"],
                       "evidenceRef": "synthetic:independent-source-review"}
        self.assert_denied(lambda: self.run_action(publication))
        reviewer, _, _ = self.runtime.principal()
        reviewer_context = admin.issue(reviewer, ORG, PROGRAM, ORIGIN, int(time.time()) + 600)
        published = self.run_action(publication, context=reviewer_context, principal=reviewer)
        self.assertEqual(published["status"], "published")
        adopted = self.run_action({"action": "adopt", "editionId": EDITION,
                                   "overlayId": created["id"], "operationId": str(uuid.uuid4())})
        self.assertEqual(adopted["status"], "active")
        upgraded = self.run_action({"action": "upgrade", "enrollmentId": ENROLLMENT,
                                    "operationId": str(uuid.uuid4())})
        self.assertEqual(upgraded, {"adoptionId": adopted["id"], "status": "explicitly_upgraded"})

    def test_exact_replay_changed_scope_and_revoked_role(self):
        """A receipt cannot authorize a changed body or bypass current role revocation."""
        request = self.create_request()
        first = self.run_action(request)
        changed = dict(request, changes=[{"action": "omit", "courseKey": "math",
                   "occurrenceKey": "math-square-root-v1", "explanation": "synthetic omission"}])
        self.assert_denied(lambda: self.run_action(changed))
        self.runtime.sql("UPDATE valoria_memberships SET status='inactive' WHERE id=%s",
                         (self.membership,))
        self.assert_denied(lambda: self.run_action(request))
        self.assertEqual(self.effect_counts(request["operationId"]), (1, 1, 1))
        self.assertIsInstance(first["id"], str)

    def test_full_identity_scope_and_digest_sql_negatives(self):
        """Real SQL rejects foreign issuer/subject/org/program and malformed digests."""
        original = list(self.scope())
        changes = [(0, secrets.token_hex(32)), (0, "short"),
                   (1, ISSUER + "/foreign"), (2, "other-opaque-subject"),
                   (3, OTHER_ORG), (4, OTHER_PROGRAM)]
        for position, value in changes:
            with self.subTest(position=position, kind=type(value).__name__):
                params = original.copy()
                params[position] = value
                def resolve():
                    """Probe the actual definer under the correct nonowner capability."""
                    with admin._database() as connection:
                        connection.execute(LOCK_SQL, tuple(params)).fetchone()
                self.assert_denied(resolve)

    def test_expired_revoked_and_immutable_identity(self):
        """Expiry/revocation deny real operations and identity remapping is independently blocked."""
        # SQL116 makes expiry immutable. Issue a genuinely short session
        # instead of changing protected timestamps as the old fixture did.
        expires = int(time.time()) + 2
        short = admin.issue(self.principal, ORG, PROGRAM, ORIGIN, expires)
        time.sleep(max(0, expires - time.time()) + 0.05)
        self.assert_denied(lambda: self.run_action({"action": "status"}, context=short))
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            self.runtime.sql("UPDATE sumlaude_private.school_admin_identity_links SET subject=%s "
                             "WHERE actor=%s", ("changed-opaque-subject", self.actor))
        self.runtime.sql("UPDATE sumlaude_private.school_admin_identity_links SET revoked_at=clock_timestamp() "
                         "WHERE actor=%s", (self.actor,))
        self.assert_denied(lambda: self.run_action({"action": "status"}))
        self.assert_denied(lambda: admin.issue(self.principal, ORG, PROGRAM, ORIGIN,
                                              int(time.time()) + 600))
        admin.revoke(self.context)
        admin.revoke(self.context)
        self.assert_denied(lambda: self.run_action({"action": "status"}))

    def test_inactive_unverified_account_and_no_admin_cannot_issue(self):
        """A valid mapped identity or learner membership alone cannot mint admin capability."""
        for assignment in ("is_active=false", "email_verified=false", "account_status='blocked'"):
            with self.subTest(assignment=assignment):
                self.runtime.sql("UPDATE users SET " + assignment + " WHERE id=%s", (self.actor,))
                self.assert_denied(lambda: admin.issue(self.principal, ORG, PROGRAM, ORIGIN,
                                                      int(time.time()) + 600))
                self.runtime.sql("UPDATE users SET is_active=true,email_verified=true,"
                                 "account_status='active' WHERE id=%s", (self.actor,))
        self.runtime.sql("UPDATE valoria_memberships SET role='learner' WHERE id=%s",
                         (self.membership,))
        self.assert_denied(lambda: admin.issue(self.principal, ORG, PROGRAM, ORIGIN,
                                              int(time.time()) + 600))

    def test_wrong_credentials_raw_grants_and_temp_namespace(self):
        """Actual learner/issuer/privileged credentials and extra SQL powers fail closed."""
        for user in ("sumlaude_app", "sumlaude_identity_issuer", "m01_admin_other", "postgres"):
            with self.subTest(user=user), override_settings(SCHOOL_ADMIN_DSN=self.runtime.dsn(user)):
                self.assert_denied(lambda: self.run_action({"action": "status"}))
        probes = [
            ("GRANT TEMP ON DATABASE sumlaude_learning TO m01_admin_operations",
             "REVOKE TEMP ON DATABASE sumlaude_learning FROM m01_admin_operations"),
            ("GRANT CREATE ON SCHEMA public TO m01_admin_operations",
             "REVOKE CREATE ON SCHEMA public FROM m01_admin_operations"),
            ("GRANT SELECT(id) ON users TO m01_admin_operations",
             "REVOKE SELECT(id) ON users FROM m01_admin_operations"),
        ]
        for grant, revoke in probes:
            with self.subTest(grant=grant):
                self.runtime.sql(grant)
                try:
                    self.assert_denied(lambda: self.run_action({"action": "status"}))
                finally:
                    self.runtime.sql(revoke)
        self.runtime.sql("GRANT TEMP ON DATABASE sumlaude_learning TO m01_admin_operations")
        with psycopg.connect(self.runtime.dsn("m01_admin_operations"), autocommit=True) as connection:
            connection.execute("CREATE TEMP TABLE users(id integer)")
            self.runtime.sql("REVOKE TEMP ON DATABASE sumlaude_learning FROM m01_admin_operations")
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                with connection.transaction():
                    connection.execute("SET LOCAL ROLE sumlaude_curriculum_admin_api")
                    connection.execute(LOCK_SQL, self.scope())

    def test_consumed_digest_and_old_wrapper_denied(self):
        """Old actor wrappers and reused digest cannot bypass the new gateway."""
        with admin._database() as connection:
            for signature in WRAPPERS:
                self.assertFalse(connection.execute(
                    "SELECT has_function_privilege(current_user,%s,'EXECUTE')",
                    (signature,)).fetchone()[0])
        admin.revoke(self.context)
        def reissue():
            """A revoked digest cannot be resurrected by the same restricted login."""
            with admin._database() as connection:
                connection.execute(
                    "SELECT sumlaude_auth.issue_school_admin_session(%s,%s,%s,%s::uuid,%s::uuid,%s)",
                    (self.principal["issuer"], self.principal["sub"], self.context["digest"],
                     ORG, PROGRAM, datetime.fromtimestamp(time.time()+60, timezone.utc)))
        self.assert_denied(reissue)

    def test_missing_adult_binding_and_revoked_declaration_deny(self):
        """School role and signed identity alone do not replace adult binding."""
        missing = {"issuer": ISSUER, "sub": "synthetic-unbound-administrator"}
        self.assert_denied(lambda: admin.issue(missing, ORG, PROGRAM, ORIGIN, int(time.time())+60))
        self.runtime.sql("UPDATE sumlaude_private.school_admin_identity_links "
                         "SET adult_status='revoked' WHERE actor=%s", (self.actor,))
        self.assert_denied(lambda: self.run_action({"action": "status"}))
        self.assert_denied(lambda: admin.issue(self.principal, ORG, PROGRAM, ORIGIN, int(time.time())+60))

    def test_wrong_attestation_and_failed_response_roll_back(self):
        """Real SQL rejects a false key; response validation failure rolls back receipt and effect."""
        request = self.create_request()
        before = self.scope_effect_counts()
        with override_settings(SCHOOL_ADMIN_ATTESTATION_KEY=secrets.token_bytes(32)):
            self.assert_denied(lambda: self.run_action(request))
        self.assertEqual(self.effect_counts(request["operationId"]), (0, 0, 0))
        self.assertEqual(self.scope_effect_counts(), before)
        original_uuid = admin._uuid
        inputs = {ORG, PROGRAM, EDITION, request["operationId"]}
        def reject_created_identifier(value):
            """Inject a client response-validator failure after real SQL has inserted."""
            if value not in inputs:
                raise admin.AdminInputError("synthetic response-validator failure")
            return original_uuid(value)
        with mock.patch.object(admin, "_uuid", side_effect=reject_created_identifier):
            self.assert_denied(lambda: self.run_action(request))
        self.assertEqual(self.effect_counts(request["operationId"]), (0, 0, 0))
        self.assertEqual(self.scope_effect_counts(), before)
        self.run_action(request)
        self.assertEqual(self.effect_counts(request["operationId"]), (1, 1, 1))

    def wait_blocked(self, waiter, blocker, timeout=3):
        """Observe PostgreSQL's actual wait graph rather than inferring blocking from elapsed time."""
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            # PostgreSQL can queue a third waiter behind the first waiting tuple lock.
            # Follow the real wait graph, including that legitimate indirect blocker.
            if self.runtime.sql("""
                WITH RECURSIVE waiting(pid) AS (
                  SELECT %s::integer UNION
                  SELECT unnest(pg_blocking_pids(pid)) FROM waiting
                ) SELECT EXISTS(SELECT 1 FROM waiting WHERE pid=%s)
            """, (waiter, blocker))[0][0]:
                return
            time.sleep(0.02)
        self.fail("Expected PostgreSQL lock wait was not observed")

    def test_each_revocation_waits_for_operation_then_denies_replay(self):
        """Session/link/user/school/program/member locks span real SQL action and exact replay."""
        cases = [
            ("session", "UPDATE sumlaude_private.school_admin_sessions SET revoked_at=clock_timestamp() "
             "WHERE digest=%s", lambda c, a, m: (c["digest"],), None),
            ("link", "UPDATE sumlaude_private.school_admin_identity_links SET revoked_at=clock_timestamp() "
             "WHERE actor=%s", lambda c, a, m: (a,), None),
            ("user", "UPDATE users SET is_active=false WHERE id=%s",
             lambda c, a, m: (a,), None),
            ("membership", "UPDATE valoria_memberships SET status='inactive' WHERE id=%s",
             lambda c, a, m: (m,), None),
            ("organization", "UPDATE valoria_organizations SET status='inactive' WHERE id=%s",
             lambda c, a, m: (ORG,), "UPDATE valoria_organizations SET status='active' WHERE id='" + ORG + "'"),
            ("program", "UPDATE valoria_programs SET status='inactive' WHERE id=%s",
             lambda c, a, m: (PROGRAM,), "UPDATE valoria_programs SET status='active' WHERE id='" + PROGRAM + "'"),
            ("legacy role", "DELETE FROM valoria_membership_roles WHERE membership_id=%s",
             lambda c, a, m: (m,), None),
        ]
        for name, revoke_sql, params, restore in cases:
            workers_stopped = False
            scope_restored = False
            with self.subTest(row=name):
                principal, actor, member = self.runtime.principal(legacy=name == "legacy role")
                context = admin.issue(principal, ORG, PROGRAM, ORIGIN, int(time.time()) + 600)
                request = self.create_request()
                paused, release, revoker_ready = threading.Event(), threading.Event(), threading.Event()
                operation_result, revoker_result = {}, {}
                original = admin._operation
                def pause_after_validation(*args):
                    """Instrument only scheduling; all authorization and SQL remain real."""
                    paused.set()
                    if not release.wait(10):
                        raise RuntimeError("Test release timeout")
                    return original(*args)
                def operation():
                    """Run the actual Python adapter in a separate real DB session."""
                    try:
                        operation_result["value"] = admin.execute(principal, context, ORG,
                                                                  PROGRAM, ORIGIN, request)
                    except BaseException as exc:
                        operation_result["error"] = exc
                def revoker():
                    """Revoke one protected row using a second owner test connection."""
                    try:
                        with psycopg.connect(self.runtime.dsn()) as db:
                            db.execute("SET LOCAL statement_timeout='12s'")
                            revoker_result["pid"] = db.info.backend_pid
                            revoker_ready.set()
                            db.execute(revoke_sql, params(context, actor, member))
                    except BaseException as exc:
                        revoker_result["error"] = exc
                worker = threading.Thread(target=operation)
                revoking = None
                revoker_started = False
                try:
                    with mock.patch.object(admin, "_operation", side_effect=pause_after_validation):
                        # The pause budget is test-only. Allow more than the
                        # 10-second pause before idle-transaction termination.
                        original_database = admin._database
                        @contextmanager
                        def race_database():
                            """Bound the test-only idle timeout above the observer budget."""
                            with original_database() as connection:
                                connection.execute("SET LOCAL idle_in_transaction_session_timeout='15s'")
                                yield connection
                        with mock.patch.object(admin, "_database", side_effect=race_database):
                            worker.start()
                            try:
                                self.assertTrue(paused.wait(3))
                                pid = self.runtime.sql("SELECT pid FROM pg_stat_activity "
                                                       "WHERE application_name='m01_qa_m01_admin_operations' "
                                                       "AND state='idle in transaction'")[0][0]
                                revoking = threading.Thread(target=revoker)
                                revoking.start()
                                revoker_started = True
                                self.assertTrue(revoker_ready.wait(3))
                                self.wait_blocked(revoker_result["pid"], pid)
                            finally:
                                release.set()
                                worker.join(15)
                                if revoker_started:
                                    revoking.join(15)
                                workers_stopped = not worker.is_alive() and (
                                    not revoker_started or not revoking.is_alive())
                                self.assertTrue(workers_stopped, "Race worker survived cleanup")
                    self.assertNotIn("error", operation_result, operation_result)
                    self.assertNotIn("error", revoker_result, revoker_result)
                    self.assert_denied(lambda: admin.execute(principal, context, ORG,
                                                             PROGRAM, ORIGIN, request))
                    self.assertEqual(self.effect_counts(request["operationId"]), (1, 1, 1))
                finally:
                    # Restore even when pause/wait assertions fail, only after
                    # workers have stopped. Do not write concurrently with a
                    # still-running revoker.
                    if workers_stopped:
                        if restore:
                            self.runtime.sql(restore)
                        scope_restored = True
            # Stop the entire loop after incomplete cleanup or restoration.
            if not workers_stopped or not scope_restored:
                self.fail("Race case did not prove worker cleanup and scope restoration; refusing next case")

    def test_expiry_during_advisory_wait_rolls_back_real_create(self):
        """Observe a real advisory wait, then expire the capability before release."""
        request, outcome = self.create_request(), {}
        before = self.scope_effect_counts()
        worker = None
        # Extend only this test's adapter lock timeout, not production policy.
        # No database operation or expiry check is mocked.
        original_database = admin._database
        @contextmanager
        def database_with_test_timeout():
            """Allow a bounded scheduling margin for the observed expiry race."""
            with original_database() as connection:
                connection.execute("SET LOCAL lock_timeout='6s'")
                yield connection
        def operation():
            """Run the real gateway with a short-lived session."""
            try:
                outcome["value"] = self.run_action(request, context=context)
            except BaseException as exc:
                outcome["error"] = exc
        with mock.patch.object(admin, "_database", side_effect=database_with_test_timeout):
            try:
                with psycopg.connect(self.runtime.dsn()) as blocker:
                    blocker.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,615))", (PROGRAM,))
                    context = admin.issue(self.principal, ORG, PROGRAM, ORIGIN, int(time.time()) + 4)
                    worker = threading.Thread(target=operation)
                    worker.start()
                    end = time.monotonic() + 2
                    pid = None
                    while time.monotonic() < end:
                        rows = self.runtime.sql("SELECT pid FROM pg_stat_activity "
                            "WHERE application_name='m01_qa_m01_admin_operations' AND wait_event='advisory'")
                        if rows:
                            pid = rows[0][0]
                            break
                        time.sleep(0.01)
                    self.assertIsNotNone(pid, outcome)
                    self.wait_blocked(pid, blocker.info.backend_pid, timeout=0.5)
                    self.assertLess(time.time(), context["expires_at"])
                    while time.time() < context["expires_at"] + 0.05:
                        time.sleep(0.01)
            finally:
                if worker is not None:
                    worker.join(15)
                    self.assertFalse(worker.is_alive())
        self.assertIsInstance(outcome.get("error"), admin.AdminDenied, outcome)
        self.assertEqual(self.effect_counts(request["operationId"]), (0, 0, 0))
        self.assertEqual(self.scope_effect_counts(), before)

    def request_with_session(self):
        """Create a genuine signed PostgreSQL Django session, without a learner cookie."""
        from django.contrib.sessions.backends.db import SessionStore
        from django.test import RequestFactory
        from identity_bff import oidc
        session = SessionStore()
        now = int(time.time())
        session.update({
            "principal": self.principal, "session_origin": ORIGIN,
            "absolute_deadline": now + 600, "last_seen": now,
            "_csrftoken": "a" * 32, admin.SESSION_KEY: self.context,
            "sealed_tokens": oidc.seal({"access_token": "synthetic-access",
                "id_token": "synthetic-id", "refresh_token": "synthetic-refresh",
                "expires_in": 300}),
        })
        session.save()
        request = RequestFactory().post("/auth/logout", secure=True, HTTP_HOST="app.sumlaude.com")
        request.sumlaude_origin = ORIGIN
        request.session = SessionStore(session_key=session.session_key)
        request.session.get("_csrftoken")  # Deliberately load before a possible concurrent change.
        return request

    def test_real_django_logout_serializes_and_deleted_session_cannot_resume(self):
        """The actual logout view waits on the Django row, revokes admin, then deletes identity."""
        from django.contrib.sessions.backends.db import SessionStore
        from django.db import connection, connections
        from identity_bff import views, oidc
        request = self.request_with_session()
        key = request.session.session_key
        stale = self.request_with_session()
        stale.session = SessionStore(session_key=key)
        stale.session.get("_csrftoken")
        logout_ready, outcome = threading.Event(), {}
        def logout():
            """Use a separate Django PostgreSQL connection for the real logout view."""
            try:
                connection.ensure_connection()
                outcome["pid"] = connection.connection.info.backend_pid
                logout_ready.set()
                with mock.patch.object(oidc, "revoke_provider", return_value=True):
                    outcome["response"] = views.logout(stale)
            except BaseException as exc:
                outcome["error"] = exc
            finally:
                connections.close_all()
        with admin.locked_identity(request):
            blocker = connection.connection.info.backend_pid
            worker = threading.Thread(target=logout)
            worker.start()
            self.assertTrue(logout_ready.wait(3))
            self.wait_blocked(outcome["pid"], blocker)
            self.assertIn("overlays", self.run_action({"action": "status"}))
        worker.join(4)
        self.assertFalse(worker.is_alive())
        self.assertNotIn("error", outcome, outcome)
        self.assertEqual(outcome["response"].status_code, 200)
        self.assertFalse(SessionStore().exists(key))
        self.assert_denied(lambda: self.run_action({"action": "status"}))
        with self.assertRaises(admin.AdminDenied):
            with admin.locked_identity(request):
                self.fail("A pre-logout cached request resumed a deleted identity")

    def test_real_django_csrf_rotation_invalidates_loaded_request(self):
        """A request loaded before a database CSRF rotation is rejected after reloading."""
        from django.contrib.sessions.backends.db import SessionStore
        request = self.request_with_session()
        newer = SessionStore(session_key=request.session.session_key)
        newer["_csrftoken"] = "b" * 32
        newer.save()
        with self.assertRaises(admin.AdminDenied):
            with admin.locked_identity(request):
                self.fail("Stale already-loaded CSRF secret was accepted")



    def oidc_patches(self):
        """Stub only the external provider; Django, admin SQL and CSRF remain real."""
        from identity_bff import oidc, issuer
        tokens = {"access_token": "synthetic-access", "id_token": "synthetic-id",
                  "refresh_token": "synthetic-refresh", "expires_in": 300}
        return [
            mock.patch.object(oidc, "authorize", return_value="https://example.invalid/authorize"),
            mock.patch.object(oidc, "exchange", return_value=dict(tokens)),
            mock.patch.object(oidc, "refresh", return_value=dict(tokens)),
            mock.patch.object(oidc, "verify_id", return_value=self.principal),
            mock.patch.object(oidc, "revoke_provider", return_value=True),
            # Existing learner issuer is outside this reduced schema, and is never admin authority.
            mock.patch.object(issuer, "issue", return_value=("b" * 64, "c" * 64)),
            mock.patch.object(issuer, "revoke", return_value=True),
        ]

    @contextmanager
    def provider_only(self):
        """Keep synthetic provider/old learner fixtures explicit and bounded to one scenario."""
        patches = self.oidc_patches()
        try:
            for patch in patches:
                patch.start()
            yield
        finally:
            for patch in reversed(patches):
                patch.stop()

    def activation_request(self):
        """Prepare a real database session and an actual JSON activation request."""
        from django.test import RequestFactory
        base = self.request_with_session()
        request = RequestFactory().post("/auth/school-admin",
            data=json.dumps({"organizationId": ORG, "programId": PROGRAM}),
            content_type="application/json", secure=True, HTTP_HOST="app.sumlaude.com")
        request.sumlaude_origin = ORIGIN
        request.session = base.session
        request.META["CSRF_COOKIE"] = request.session["_csrftoken"]
        return request

    def test_real_http_csrf_activation_status_logout(self):
        """Run actual Django middleware and PostgreSQL with a synthetic OIDC provider only."""
        from django.test import Client
        route = ("/api/valoria/school-admin/organizations/" + ORG +
                 "/programs/" + PROGRAM + "/curriculum")
        client = Client(enforce_csrf_checks=True, HTTP_HOST="app.sumlaude.com")
        def token():
            """Fetch a genuinely masked CSRF token from the BFF and its DB session."""
            response = client.get("/auth/csrf", secure=True)
            self.assertEqual(response.status_code, 200, response.content)
            return response.json()["csrf_token"]
        def post(path, payload, csrf, origin=ORIGIN):
            """Exercise the real exact-origin and Django CSRF middleware."""
            return client.post(path, data=json.dumps(payload), content_type="application/json",
                secure=True, HTTP_ORIGIN=origin, HTTP_X_CSRFTOKEN=csrf)
        with self.provider_only():
            before_login = token()
            self.assertEqual(client.get("/auth/login", secure=True).status_code, 302)
            state = client.session["transaction"]["state"]
            callback = client.get("/auth/callback?state=" + state + "&code=synthetic", secure=True)
            self.assertEqual(callback.status_code, 302, callback.content)
            signed_csrf = token()
            body = {"organizationId": ORG, "programId": PROGRAM}
            self.assertEqual(post("/auth/school-admin", body, before_login).status_code, 403)
            self.assertEqual(post("/auth/school-admin", body, signed_csrf,
                                  origin="https://evil.example").status_code, 403)
            old_cookie = client.cookies[settings.SESSION_COOKIE_NAME].value
            activated = post("/auth/school-admin", body, signed_csrf)
            self.assertEqual(activated.status_code, 200, activated.content)
            self.assertNotEqual(client.cookies[settings.SESSION_COOKIE_NAME].value, old_cookie)
            self.assertNotIn("sealed_secret", activated.content.decode())
            self.assertNotIn("digest", activated.content.decode())
            self.assertEqual(post(route, {"action": "status"}, signed_csrf).status_code, 403)
            current = token()
            result = post(route, {"action": "status"}, current)
            self.assertEqual(result.status_code, 200, result.content)
            self.assertIn("overlays", result.json())
            self.assertEqual(post("/auth/logout", {}, current).status_code, 200)
            self.assertNotEqual(post(route, {"action": "status"}, current).status_code, 200)

    def test_rotating_view_blocks_stale_post_and_get_and_outer_save(self):
        """A real refresh/CSRF rotation is durable before stale GET/POST requests can resume."""
        from django.contrib.sessions.backends.db import SessionStore
        from django.contrib.sessions.middleware import SessionMiddleware
        from django.db import connection, connections
        from django.middleware.csrf import CsrfViewMiddleware, _does_token_match
        from django.test import RequestFactory
        from identity_bff import views, school_admin_views
        refresh_request = self.request_with_session()
        key = refresh_request.session.session_key
        stored = SessionStore(session_key=key)
        stored.update({"age_choice": "adult", "s03_digest": "c" * 64})
        stored.save()
        refresh_request.session = SessionStore(session_key=key)
        refresh_request.session.get("_csrftoken")
        refresh_request.META["CSRF_COOKIE"] = "a" * 32
        stale_post = RequestFactory().post("/admin-test",
            data='{"action":"status"}', content_type="application/json", secure=True)
        stale_get = RequestFactory().get("/auth/csrf", secure=True)
        for request in (stale_post, stale_get):
            request.sumlaude_origin = ORIGIN
            request.session = SessionStore(session_key=key)
            request.session.get("_csrftoken")
            request.META["CSRF_COOKIE"] = "a" * 32
        saved, release = threading.Event(), threading.Event()
        results, ready = {}, {name: threading.Event() for name in ("post", "get")}
        original_response = SessionMiddleware.process_response
        def pause_persisted(middleware, request, response):
            """Pause after the real inner session save, while the outer DB transaction holds the row."""
            result = original_response(middleware, request, response)
            if request is refresh_request:
                saved.set()
                if not release.wait(5):
                    raise RuntimeError("Rotation test release timeout")
            return result
        def rotate():
            """Call the real existing refresh view on its own PostgreSQL connection."""
            try:
                connection.ensure_connection()
                results["rotate_pid"] = connection.connection.info.backend_pid
                results["refresh"] = views.refresh(refresh_request)
            except BaseException as exc:
                results["refresh_error"] = exc
            finally:
                connections.close_all()
        def stale(name, request):
            """Let stale requests block behind the real row lock before revalidation."""
            try:
                connection.ensure_connection()
                results[name + "_pid"] = connection.connection.info.backend_pid
                ready[name].set()
                results[name] = (views.csrf(request) if name == "get" else
                    school_admin_views.curriculum(request, uuid.UUID(ORG), uuid.UUID(PROGRAM)))
            except BaseException as exc:
                results[name + "_error"] = exc
            finally:
                connections.close_all()
        with self.provider_only(), mock.patch.object(
                SessionMiddleware, "process_response", new=pause_persisted):
            rotating = threading.Thread(target=rotate)
            rotating.start()
            self.assertTrue(saved.wait(3), results)
            workers = [threading.Thread(target=stale, args=(name, request))
                       for name, request in (("post", stale_post), ("get", stale_get))]
            for worker in workers:
                worker.start()
            try:
                for name in ("post", "get"):
                    self.assertTrue(ready[name].wait(3), results)
                    self.wait_blocked(results[name + "_pid"], results["rotate_pid"])
            finally:
                release.set()
                rotating.join(5)
                for worker in workers:
                    worker.join(5)
        self.assertFalse(rotating.is_alive() or any(worker.is_alive() for worker in workers))
        self.assertFalse([key for key in results if key.endswith("_error")], results)
        self.assertEqual(results["refresh"].status_code, 200, results["refresh"].content)
        self.assertEqual(results["post"].status_code, 403)
        self.assertEqual(results["get"].status_code, 200)
        fresh = SessionStore(session_key=key)
        self.assertNotEqual(fresh["_csrftoken"], "a" * 32)
        masked = json.loads(results["get"].content)["csrf_token"]
        self.assertTrue(_does_token_match(masked, fresh["_csrftoken"]))
        self.assertFalse(_does_token_match(masked, "a" * 32))
        # Simulate a later successful session update before the delayed outer middleware runs.
        fresh.update({"_csrftoken": "d" * 32, "later_state": "must-survive-delayed-response"})
        fresh.save()
        response = CsrfViewMiddleware(lambda request: None).process_response(
            refresh_request, results["refresh"])
        SessionMiddleware(lambda request: None).process_response(refresh_request, response)
        final = SessionStore(session_key=key)
        self.assertEqual(final["_csrftoken"], "d" * 32)
        self.assertEqual(final["later_state"], "must-survive-delayed-response")

    def test_actual_final_middleware_save_failure_compensates_capability(self):
        """A real SQL error during the final Django save rolls back identity and revokes new admin."""
        from django.contrib.sessions.backends.db import SessionStore
        from django.db import connection
        from identity_bff import school_admin_views
        request = self.activation_request()
        old_key = request.session.session_key
        before = self.runtime.sql("SELECT count(*) FROM sumlaude_private.school_admin_sessions "
                                  "WHERE identity_id IN (SELECT id FROM sumlaude_private.school_admin_identity_links WHERE actor=%s)", (self.actor,))[0][0]
        original_save, injected = SessionStore.save, []
        def fail_final_save(store, *args, **kwargs):
            """Inject a genuine PostgreSQL failure only after CSRF middleware changes the secret."""
            if store is request.session and store.get("_csrftoken") != "a" * 32:
                injected.append(True)
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1/0")
            return original_save(store, *args, **kwargs)
        with self.provider_only(), mock.patch.object(SessionStore, "save", new=fail_final_save):
            response = school_admin_views.activate(request)
        self.assertTrue(injected)
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(settings.SESSION_COOKIE_NAME, response.cookies)
        self.assertTrue(SessionStore().exists(old_key))
        counts = self.runtime.sql("SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL) "
                                 "FROM sumlaude_private.school_admin_sessions WHERE identity_id IN "
                                 "(SELECT id FROM sumlaude_private.school_admin_identity_links WHERE actor=%s)",
                                 (self.actor,))[0]
        self.assertEqual(counts, (before + 1, 0))

    def test_actual_outer_transaction_commit_failure_compensates_capability(self):
        """A deferred real PostgreSQL trigger fails COMMIT after all middleware saves have succeeded."""
        from django.contrib.sessions.backends.db import SessionStore
        from identity_bff import school_admin_views
        request = self.activation_request()
        old_key = request.session.session_key
        before = self.runtime.sql("SELECT count(*) FROM sumlaude_private.school_admin_sessions "
                                  "WHERE identity_id IN (SELECT id FROM sumlaude_private.school_admin_identity_links WHERE actor=%s)", (self.actor,))[0][0]
        self.runtime.sql("""
            CREATE SEQUENCE public.m01_commit_trigger_observed;
            GRANT USAGE,SELECT ON SEQUENCE public.m01_commit_trigger_observed TO m01_identity_runtime;
            CREATE FUNCTION public.m01_reject_session_commit() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
              PERFORM nextval('public.m01_commit_trigger_observed');
              RAISE EXCEPTION 'SYNTHETIC_DEFERRED_SESSION_COMMIT_FAILURE';
            END $$;
            CREATE CONSTRAINT TRIGGER m01_reject_session_commit
              AFTER INSERT OR UPDATE ON public.django_session
              DEFERRABLE INITIALLY DEFERRED FOR EACH ROW
              EXECUTE FUNCTION public.m01_reject_session_commit();
        """, database="m01_identity")
        try:
            with self.provider_only():
                response = school_admin_views.activate(request)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(self.runtime.sql(
                "SELECT is_called FROM public.m01_commit_trigger_observed",
                database="m01_identity"), [(True,)])
            self.assertNotIn(settings.SESSION_COOKIE_NAME, response.cookies)
            self.assertTrue(SessionStore().exists(old_key))
            counts = self.runtime.sql("SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL) "
                                     "FROM sumlaude_private.school_admin_sessions WHERE identity_id IN "
                                 "(SELECT id FROM sumlaude_private.school_admin_identity_links WHERE actor=%s)",
                                     (self.actor,))[0]
            self.assertEqual(counts, (before + 1, 0))
        finally:
            self.runtime.sql("DROP TRIGGER m01_reject_session_commit ON public.django_session;"
                             "DROP FUNCTION public.m01_reject_session_commit();"
                             "DROP SEQUENCE public.m01_commit_trigger_observed;", database="m01_identity")


# Section: Qualify the actual Django session migration footprint independently.
# No S03 data or provider call is needed. Only the private fixture uses TCP.
def qualify_session_store(runtime):
    """Qualify real migrations, role-scoped SCRAM and session-only runtime DML.

    DBA setup uses the fixture's private owner-only Unix socket. The dedicated
    runtime role must use the exact loopback DB and SCRAM password. This does
    not qualify the actual host HBA, and never accesses persistent DEV.
    """
    if not getattr(runtime, "session_store_tcp", False):
        raise RuntimeError("Dedicated disposable session-store TCP fixture required")
    name = SESSION_STORE_NAME
    password = secrets.token_urlsafe(48)
    control_password = secrets.token_urlsafe(48)
    runtime.sql("CREATE DATABASE " + name + " OWNER postgres ENCODING 'UTF8' TEMPLATE template0",
                database="postgres")
    # The two passwords are freshly generated test values, never argv or
    # output. Compose SQL with psycopg's identifier/literal quoting only.
    control = "m01_session_unrelated_qa"
    with psycopg.connect(runtime.dsn("postgres", "postgres"), autocommit=True) as owner:
        for login, value in ((name, password), (control, control_password)):
            owner.execute(pgsql.SQL(
                "CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS "
                "NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}"
            ).format(pgsql.Identifier(login), pgsql.Literal(value)))
        evidence = owner.execute(
            "SELECT count(*) FROM pg_authid WHERE rolname IN (%s,%s) "
            "AND rolpassword LIKE 'SCRAM-SHA-256$%%'", (name, control)).fetchone()
        if evidence != (2,):
            raise AssertionError("Fixture runtime SCRAM verifier not established")
        if owner.execute("SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL").fetchone() != (0,):
            raise AssertionError("Fixture HBA parse failed")
        start_time = owner.execute("SELECT pg_postmaster_start_time()").fetchone()[0]

    def tcp(login, database, value):
        """Use only the already verified disposable postmaster's loopback port."""
        return make_conninfo(host="127.0.0.1", port=runtime.port, dbname=database,
                             user=login, password=value, connect_timeout=5,
                             sslmode="disable", gssencmode="disable")

    def denied(dsn, expected):
        """Require an authentication/HBA rejection, not a connection timeout."""
        try:
            with psycopg.connect(dsn, autocommit=True):
                pass
        except psycopg.OperationalError as exc:
            if expected not in str(exc):
                raise AssertionError("Unexpected fixture connection denial category") from None
            return
        raise AssertionError("Forbidden fixture connection succeeded")

    # Check a generic fallback connection on this fixture, and confirm PUBLIC
    # CONNECT still exists on the unrelated database. Role-specific denial
    # must override it without disabling other roles.
    with psycopg.connect(tcp(control, "postgres", control_password), autocommit=True) as db:
        if db.execute("SELECT current_user,pg_postmaster_start_time(),"
                      "has_database_privilege(%s,'postgres','CONNECT')",
                      (name,)).fetchone() != (control, start_time, True):
            raise AssertionError("Unrelated SCRAM control or PUBLIC CONNECT fixture drift")
    denied(tcp(name, name, secrets.token_urlsafe(48)), "password authentication failed")
    denied(tcp(name, "postgres", password), "pg_hba.conf rejects connection")
    denied(make_conninfo(runtime.dsn(name, name), password=password),
           "pg_hba.conf rejects connection")
    print("M01_DISPOSABLE_SCRAM_WRONG_PASSWORD_CROSS_DB_SOCKET_DENIAL_PASS", flush=True)
    # The migration process is the fixture owner, never the runtime login.
    # Use the existing common settings/migration apps with all feature flags OFF.
    # A nonresolving fixture issuer ensures this is not a provider test.
    env = {
        "PATH": "/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "DJANGO_SETTINGS_MODULE": "config.settings",
        "DJANGO_SECRET_KEY": "synthetic-session-qa-" + secrets.token_hex(32),
        "TOKEN_FERNET_KEY": Fernet.generate_key().decode("ascii"),
        "PRODUCT_ORIGIN": ORIGIN,
        "OIDC_ISSUER": "https://identity.example.invalid/realms/session-store",
        "OIDC_CLIENT_ID": "synthetic-session-store-qa",
        "OIDC_CLIENT_SECRET": "synthetic-only-unused",
        "SUMLAUDE_ISSUER_DSN": "dbname=disabled_session_store_qa",
        "SUMLAUDE_SCHOOL_ADMIN_ENABLED": "0",
        "IDENTITY_PG_DATABASE": name,
        "IDENTITY_PG_USER": "postgres",
        "IDENTITY_PG_PASSWORD": "unused-private-local-socket",
        "IDENTITY_PG_HOST": str(runtime.sock),
        "IDENTITY_PG_PORT": str(runtime.port),
    }
    command([sys.executable, "-B", "manage.py", "migrate", "--noinput",
             "--verbosity", "0"], cwd=IDENTITY, env=env)
    tables = runtime.sql(
        "SELECT tablename,tableowner FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
        database=name)
    if tables != [("django_content_type", "postgres"), ("django_migrations", "postgres"),
                  ("django_session", "postgres")]:
        raise AssertionError("Unexpected actual Django session migration footprint")
    migrations = runtime.sql("SELECT app,name FROM django_migrations ORDER BY app,name", database=name)
    if migrations != [("contenttypes", "0001_initial"), ("contenttypes", "0002_remove_content_type_name"),
                      ("sessions", "0001_initial")]:
        raise AssertionError("Unexpected Django migration lineage")
    print("M01_ACTUAL_DJANGO_SESSION_MIGRATIONS_PASS tables=3 migrations=3", flush=True)

    # Reuse the existing production session-only permission model, but only
    # against the new, independently named disposable database. Revoke TEMP
    # with all other PUBLIC database privileges. No owner or inherited role.
    runtime.sql("REVOKE ALL ON DATABASE " + name + " FROM PUBLIC; "
                "GRANT CONNECT ON DATABASE " + name + " TO " + name + "; "
                "REVOKE ALL ON SCHEMA public FROM PUBLIC; "
                "GRANT USAGE ON SCHEMA public TO " + name + "; "
                "GRANT SELECT,INSERT,UPDATE,DELETE ON public.django_session TO " + name,
                database=name)
    role = runtime.sql(
        "SELECT rolcanlogin,rolinherit,rolsuper,rolbypassrls,rolcreatedb,rolcreaterole,rolreplication,"
        " EXISTS(SELECT 1 FROM pg_auth_members WHERE member=r.oid) "
        "FROM pg_roles r WHERE rolname=%s", (name,), database=name)
    if role != [(True, False, False, False, False, False, False, False)]:
        raise AssertionError("Session-only runtime role flags/membership drift")
    with psycopg.connect(tcp(name, name, password), autocommit=True) as db:
        if db.execute("SELECT current_database(),host(inet_server_addr()),"
                      "inet_server_port(),pg_postmaster_start_time()").fetchone() != (
                          name, "127.0.0.1", runtime.port, start_time):
            raise AssertionError("Unexpected authenticated fixture TCP identity")
        proof = db.execute(
            "SELECT current_user,inet_server_addr() IS NOT NULL,"
            "has_database_privilege(current_user,current_database(),'CONNECT'),"
            "has_database_privilege(current_user,current_database(),'CREATE,TEMPORARY'),"
            "has_schema_privilege(current_user,'public','USAGE'),"
            "has_schema_privilege(current_user,'public','CREATE'),"
            "has_table_privilege(current_user,'public.django_session','SELECT'),"
            "has_table_privilege(current_user,'public.django_session','INSERT'),"
            "has_table_privilege(current_user,'public.django_session','UPDATE'),"
            "has_table_privilege(current_user,'public.django_session','DELETE'),"
            "has_table_privilege(current_user,'public.django_session','TRUNCATE,REFERENCES,TRIGGER'),"
            "has_table_privilege(current_user,'public.django_migrations','SELECT,INSERT,UPDATE,DELETE,TRUNCATE'),"
            "has_table_privilege(current_user,'public.django_content_type','SELECT,INSERT,UPDATE,DELETE,TRUNCATE')"
        ).fetchone()
        if proof != (name, True, True, False, True, False, True, True, True, True, False, False, False):
            raise AssertionError("Unexpected effective session runtime permissions")
        for statement in (
            "SELECT * FROM public.django_migrations",
            "SELECT * FROM public.django_content_type",
            "CREATE TABLE public.forbidden(value integer)",
            "CREATE TEMP TABLE forbidden(value integer)",
            "TRUNCATE public.django_session",
        ):
            try:
                db.execute(statement)
            except psycopg.errors.InsufficientPrivilege:
                continue
            raise AssertionError("Forbidden session role operation unexpectedly succeeded")
    print("M01_REAL_SESSION_RUNTIME_DML_ONLY_PASS", flush=True)

    # Exercise the original Django backend and actual Fernet envelope with a
    # fresh runtime process. Only synthetic strings are ever stored or read.
    env["IDENTITY_PG_USER"] = name
    env["IDENTITY_PG_HOST"] = "127.0.0.1"
    env["IDENTITY_PG_PASSWORD"] = password
    script = r"""
import django
django.setup()
from django.db import connection, connections
from django.contrib.sessions.backends.db import SessionStore
from django.contrib.sessions.models import Session
from identity_bff import oidc
fixture = {"id_token":"synthetic-id", "access_token":"synthetic-access",
           "refresh_token":"synthetic-refresh", "expires_in":300}
session = SessionStore()
session["sealed_tokens"] = oidc.seal(fixture)
session["test_marker"] = "session-store-only"
session.set_expiry(1800)
session.save()
original = session.session_key
connections.close_all()
restored = SessionStore(session_key=original)
assert restored["test_marker"] == "session-store-only"
assert oidc.unseal(restored["sealed_tokens"]) == fixture
row = Session.objects.get(session_key=original)
decoded = row.get_decoded()
assert set(decoded) == {"sealed_tokens", "test_marker", "_session_expiry"}
assert decoded["sealed_tokens"] != str(fixture)
assert all(value not in decoded["sealed_tokens"] for value in
           ("synthetic-id", "synthetic-access", "synthetic-refresh"))
restored.cycle_key()
new = restored.session_key
assert new != original and not SessionStore().exists(original)
connections.close_all()
current = SessionStore(session_key=new)
assert oidc.unseal(current["sealed_tokens"]) == fixture
current["test_marker"] = "updated"
current.save()
assert SessionStore(session_key=new)["test_marker"] == "updated"
current.flush()
assert not SessionStore().exists(new)
assert Session.objects.count() == 0
connections.close_all()
print("M01_REAL_DJANGO_SESSION_ENCRYPTION_PERSIST_ROTATE_DELETE_PASS")
"""
    output = command([sys.executable, "-B", "-c", script], cwd=IDENTITY, env=env)
    if output.strip() != "M01_REAL_DJANGO_SESSION_ENCRYPTION_PERSIST_ROTATE_DELETE_PASS":
        raise AssertionError("Unexpected session-store test result")
    print(output.strip(), flush=True)
    # No claim of global database isolation from grants on this one DB:
    # other databases can retain PUBLIC CONNECT. The final owner operation
    # must verify a database/role-specific pg_hba boundary on the real host.
    if any(value.encode("ascii") in (runtime.root / "server.log").read_bytes()
           for value in (password, control_password)):
        raise AssertionError("Synthetic credential in fixture server log")
    print("M01_DISPOSABLE_SESSION_STORE_SECRET_LOG_CHECK_PASS", flush=True)
    print("M01_ACTUAL_HOST_HBA_AND_INSTALLATION_NOT_QUALIFIED", flush=True)
    runtime.tests_passed = True


# Section: Explicit CLI, source verification, focused unittest run and cleanup.
def main():
    """Run only this feature's real disposable tests and return their actual status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--source-root", type=Path)
    parser.add_argument("--session-store-only", action="store_true",
                        help="Test actual Django migrations and limited session DML only")
    args = parser.parse_args()
    if args.session_store_only:
        if args.source_root is not None:
            parser.error("--session-store-only does not load S03 source")
        with cluster(args.postgres_bin.resolve(), session_store_tcp=True) as runtime:
            qualify_session_store(runtime)
        return 0
    if args.source_root is None:
        parser.error("--source-root is required for school-admin gateway tests")
    sources = checked_sources(args.source_root.resolve())
    with cluster(args.postgres_bin.resolve()) as runtime:
        runtime.prepare(sources)
        SchoolAdminPostgresTests.runtime = runtime
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SchoolAdminPostgresTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        runtime.tests_passed = result.wasSuccessful()
        if not runtime.tests_passed:
            return 1
        print("M01_S03_SQL116_ADMIN_GATEWAY_PG16_REDUCED_SCHEMA_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
