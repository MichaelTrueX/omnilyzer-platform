"""File: services/identity/tests/run_school_admin_pg16.py
Purpose: Execute the M01 school-admin boundary on disposable PostgreSQL 16 with
    real restricted connections, original SQL110 operations, row-lock races and
    a separate real Django session database. All people, schools and keys are
    synthetic. This is reduced-schema source QA, not production-schema parity.
Related: identity_bff/{school_admin,school_admin_views,views}.py,
    tests/test_school_admin.py; SHSLearningStudio PR389 at
    a943db90add93db26e45bbbebf002c876d23f634 (exact administrator block of SQL111).

Run with the identity requirements installed:
    python services/identity/tests/run_school_admin_pg16.py \
        --postgres-bin /absolute/extracted/postgresql/16/bin \
        --source-root /absolute/pinned/SHSLearningStudio/source

Only an unprivileged omnilyzerdev process may start this harness. It creates
and removes its own socket-only cluster inside this checkout's .qa directory.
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
    "backend/migrations/111_sumlaude_dedicated_curriculum_preview.sql":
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
def cluster(pg_bin):
    """Create a fresh private Unix-socket PG16 cluster and always stop/remove it."""
    if os.getuid() == 0 or socket.gethostname().split(".")[0] != "omnilyzerdev":
        raise RuntimeError("Only unprivileged authorized omnilyzerdev source QA is allowed")
    if "16.15" not in command([str(pg_bin / "postgres"), "--version"]):
        raise RuntimeError("The reviewed PostgreSQL 16.15 runtime is required")
    scratch = REPO / ".qa"
    scratch.mkdir(mode=0o700, exist_ok=True)
    if scratch.is_symlink() or scratch.stat().st_uid != os.getuid():
        raise RuntimeError("Private owned scratch directory required")
    os.chmod(scratch, 0o700)
    with tempfile.TemporaryDirectory(prefix="apg_", dir=scratch) as name:
        root = Path(name)
        data, sock = root / "data", root / "sock"
        sock.mkdir(mode=0o700)
        if len(str(sock)) + 16 >= 108:
            raise RuntimeError("Unix socket path is too long")
        port = 50000 + secrets.randbelow(10000)
        command([str(pg_bin / "initdb"), "-D", str(data), "-U", "postgres",
                 "--auth-local=trust", "--auth-host=reject", "--no-locale", "--encoding=UTF8"])
        with (data / "postgresql.conf").open("a") as stream:
            stream.write("\nlisten_addresses=''\nunix_socket_permissions=0700\n"
                         f"unix_socket_directories='{sock}'\nport={port}\n"
                         "max_connections=30\nshared_buffers='16MB'\nlog_min_messages=warning\n")
        started = False
        try:
            command([str(pg_bin / "pg_ctl"), "-D", str(data), "-l", str(root / "server.log"),
                     "-w", "start"])
            started = True
            runtime = Runtime(root, pg_bin, sock, port)
            with psycopg.connect(runtime.dsn("postgres", "postgres"), autocommit=True) as db:
                assert db.execute("SHOW listen_addresses").fetchone() == ("",)
                db.execute("CREATE DATABASE sumlaude_learning")
                db.execute("CREATE DATABASE m01_identity")
            print("POSTGRES", "16.15", "socket-only", "uid=" + str(os.getuid()), flush=True)
            yield runtime
        finally:
            # Closing Django connections releases session locks before cluster cleanup.
            if "django.db" in sys.modules:
                from django.db import connections
                connections.close_all()
            if started:
                command([str(pg_bin / "pg_ctl"), "-D", str(data), "-m", "fast", "-w", "stop"])
            print("DISPOSABLE_CLUSTER_STOPPED", flush=True)


class Runtime:
    """Keep synthetic connection metadata and exact fixture preparation in one test scope."""

    def __init__(self, root, pg_bin, sock, port):
        """Retain paths only; no real service or credential is discovered."""
        self.root, self.pg_bin, self.sock, self.port = root, pg_bin, sock, port
        self.key = secrets.token_bytes(32)
        self.actor = 20000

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
        """Load SQL109/110 and exact S03 SQL111 admin block in the reduced fixture."""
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
        migration = sources["backend/migrations/111_sumlaude_dedicated_curriculum_preview.sql"]
        block = migration[migration.index("-- Separate NOLOGIN capability for future M01 school administration."):
                          migration.index("-- Down Migration")]
        candidate = stage / "111-exact-admin-block.sql"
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
        # SQL111 makes expiry immutable. Issue a genuinely short session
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
        with override_settings(SCHOOL_ADMIN_ATTESTATION_KEY=secrets.token_bytes(32)):
            self.assert_denied(lambda: self.run_action(request))
        self.assertEqual(self.effect_counts(request["operationId"]), (0, 0, 0))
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
                    if not release.wait(5):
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
                            revoker_result["pid"] = db.info.backend_pid
                            revoker_ready.set()
                            db.execute(revoke_sql, params(context, actor, member))
                    except BaseException as exc:
                        revoker_result["error"] = exc
                with mock.patch.object(admin, "_operation", side_effect=pause_after_validation):
                    worker = threading.Thread(target=operation)
                    worker.start()
                    self.assertTrue(paused.wait(3))
                    pid = self.runtime.sql("SELECT pid FROM pg_stat_activity "
                                           "WHERE application_name='m01_qa_m01_admin_operations' "
                                           "AND state='idle in transaction'")[0][0]
                    revoking = threading.Thread(target=revoker)
                    revoking.start()
                    try:
                        self.assertTrue(revoker_ready.wait(3))
                        self.wait_blocked(revoker_result["pid"], pid)
                    finally:
                        release.set()
                        worker.join(5)
                        revoking.join(5)
                try:
                    self.assertFalse(worker.is_alive() or revoking.is_alive())
                    self.assertNotIn("error", operation_result, operation_result)
                    self.assertNotIn("error", revoker_result, revoker_result)
                    self.assert_denied(lambda: admin.execute(principal, context, ORG,
                                                             PROGRAM, ORIGIN, request))
                    self.assertEqual(self.effect_counts(request["operationId"]), (1, 1, 1))
                finally:
                    if restore:
                        self.runtime.sql(restore)

    def test_expiry_during_advisory_wait_rolls_back_real_create(self):
        """Post-operation resolver rejects elapsed expiry after the business wrapper waited."""
        # Start early in a second so expiry is observable while staying below the 2s lock timeout.
        while not 0.1 < time.time() % 1 < 0.25:
            time.sleep(0.02)
        context = admin.issue(self.principal, ORG, PROGRAM, ORIGIN, int(time.time()) + 1)
        request, outcome = self.create_request(), {}
        def operation():
            """Run the unmodified real adapter while an existing programme lock is held."""
            try:
                outcome["value"] = self.run_action(request, context=context)
            except BaseException as exc:
                outcome["error"] = exc
        with psycopg.connect(self.runtime.dsn()) as blocker:
            blocker.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,615))", (PROGRAM,))
            worker = threading.Thread(target=operation)
            worker.start()
            end = time.monotonic() + 1
            pid = None
            while time.monotonic() < end:
                rows = self.runtime.sql("SELECT pid FROM pg_stat_activity "
                    "WHERE application_name='m01_qa_m01_admin_operations' AND wait_event='advisory'")
                if rows:
                    pid = rows[0][0]
                    break
                time.sleep(0.01)
            self.assertIsNotNone(pid, outcome)
            self.wait_blocked(pid, blocker.info.backend_pid, timeout=0.3)
            self.assertLess(time.time(), context["expires_at"])
            while time.time() < context["expires_at"] + 0.04:
                time.sleep(0.01)
        worker.join(4)
        self.assertFalse(worker.is_alive())
        self.assertIsInstance(outcome.get("error"), admin.AdminDenied, outcome)
        self.assertEqual(self.effect_counts(request["operationId"]), (0, 0, 0))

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
            CREATE FUNCTION public.m01_reject_session_commit() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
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
            self.assertNotIn(settings.SESSION_COOKIE_NAME, response.cookies)
            self.assertTrue(SessionStore().exists(old_key))
            counts = self.runtime.sql("SELECT count(*),count(*) FILTER(WHERE revoked_at IS NULL) "
                                     "FROM sumlaude_private.school_admin_sessions WHERE identity_id IN "
                                 "(SELECT id FROM sumlaude_private.school_admin_identity_links WHERE actor=%s)",
                                     (self.actor,))[0]
            self.assertEqual(counts, (before + 1, 0))
        finally:
            self.runtime.sql("DROP TRIGGER m01_reject_session_commit ON public.django_session;"
                             "DROP FUNCTION public.m01_reject_session_commit();", database="m01_identity")


# Section: Explicit CLI, source verification, focused unittest run and cleanup.
def main():
    """Run only this feature's real disposable tests and return their actual status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--postgres-bin", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    args = parser.parse_args()
    sources = checked_sources(args.source_root.resolve())
    with cluster(args.postgres_bin.resolve()) as runtime:
        runtime.prepare(sources)
        SchoolAdminPostgresTests.runtime = runtime
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SchoolAdminPostgresTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        if not result.wasSuccessful():
            return 1
        print("M01_S03_SQL111_ADMIN_GATEWAY_PG16_REDUCED_SCHEMA_PASS", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
