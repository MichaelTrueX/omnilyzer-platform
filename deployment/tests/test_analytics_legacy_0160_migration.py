"""File: deployment/tests/test_analytics_legacy_0160_migration.py
Purpose: Negative read-only tests for one exact historical root OAT lineage.
Related: deployment/analytics_legacy_0160_migration.py,
         deployment/analytics_route_journal.py and replay_sqlite.py.
"""
from __future__ import annotations

import copy
from contextlib import closing, ExitStack, nullcontext
from io import StringIO
import os
import sqlite3
import tempfile
import stat
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import patch

from deployment.analytics_legacy_0160_migration import (
    _validate_historical_documents, _preflight, _apply, main,
    _held_replay_evidence, _live_uid991_route,
    _publish_root_protected_certificate,
    _require_same_certificate_filesystem,
    _review_root_installed_operator_path,
)
from deployment.analytics_route_journal import (
    LEGACY_REQUEST, LEGACY_IMAGE, LEGACY_GREEN,
)
from deployment.tests.test_analytics_legacy_0160_attestation import legacy_intent


class HistoricalRootOATLineageTests(unittest.TestCase):
    def setUp(self):
        self.returned=legacy_intent()
        self.before={**self.returned,"generation":1,"phase":"switched"}
        self.restored={**self.before,"phase":"restored"}
        self.base={
            "before":{"route":{"journal":self.before}},
            "restored":{"journal":self.restored},
            "returned":{"journal":self.returned},
            "result":{"pass":True,"replay_unchanged":True,"database_unchanged":True},
        }

    def accept(self, docs):
        return _validate_historical_documents(
            docs["before"], docs["restored"], docs["returned"],
            docs["result"], self.returned,
        )

    def test_exact_historical_generation2_same_request_lineage(self):
        self.assertIsNone(self.accept(self.base))

    def test_unknown_generation_request_container_or_return_hard_hold(self):
        cases=(
            ("before","generation",2),("before","phase","restored"),
            ("restored","phase","switched"),("returned","generation",3),
            ("returned","phase","restored"),
            ("returned","request_sha256","f"*64),
            ("returned","next_image","mutable:image"),
            ("returned","next_container_id","0"*64),
            ("returned","next_slot","blue"),
        )
        for kind,key,value in cases:
            with self.subTest(kind=kind,key=key), self.assertRaises(ValueError):
                changed=copy.deepcopy(self.base)
                record=changed[kind]["route"]["journal"] if kind=="before" else changed[kind]["journal"]
                record[key]=value
                self.accept(changed)

    def test_before_and_restored_pinned_oci_identities_must_agree(self):
        # No original OAT certificate for a switched or restored foreign
        # image/container, even when the final current journal is identical.
        for key,value in (
            ("next_container_id","a"*64),
            ("next_image","oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "a"*64),
            ("previous_container_id","b"*64),
            ("previous_image","oci-dev.omnilyzer.ai/omnilyzer/analytics@sha256:" + "b"*64),
        ):
            for which in ("before","restored"):
                with self.subTest(which=which,key=key), self.assertRaises(ValueError):
                    changed=copy.deepcopy(self.base)
                    record=(changed["before"]["route"]["journal"]
                            if which=="before" else changed["restored"]["journal"])
                    record[key]=value
                    self.accept(changed)

    def test_uid991_child_probe_imports_exact_reviewed_source(self):
        from unittest.mock import patch
        chosen=Path("/opt/omnilyzer/deployment/analytics-app-release-" + "f"*40)
        def intercepted(args, **kwargs):
            code=args[-1]
            self.assertIn(repr(str(chosen)),code)
            self.assertNotIn("analytics-app-release-330f3255",code)
            self.assertEqual(args[1:7],["--reuid","991","--regid","991","--groups","992"])
            os.write(kwargs["stdout"], b"M05_LEGACY_UID991_ACTIVE_IMAGE_ROUTE_PASS\n")
            return SimpleNamespace(returncode=0)
        with patch("deployment.analytics_legacy_0160_migration.subprocess.run",
                   side_effect=intercepted):
            self.assertIsNone(_live_uid991_route(chosen))

    def test_probe_diagnostic_never_echoes_untrusted_stderr(self):
        output = StringIO()
        def failed(args, **kwargs):
            os.write(kwargs["stderr"], b"secret probe marker /private/path")
            return SimpleNamespace(returncode=7, stdout="")
        with (patch("deployment.analytics_legacy_0160_migration.subprocess.run", side_effect=failed),
              patch("deployment.analytics_legacy_0160_migration.os.getuid", return_value=0),
              patch("deployment.analytics_legacy_0160_migration.os.geteuid", return_value=0),
              patch("sys.stderr", output), self.assertRaises(ValueError)):
            _live_uid991_route(Path("/reviewed"))
        self.assertIn("operation=uid991_route_probe returncode=7 stderr_present=1", output.getvalue())
        self.assertNotIn("secret", output.getvalue())
        self.assertNotIn("/private/path", output.getvalue())

    def test_main_root_diagnostic_has_phase_and_safe_exception_category(self):
        output = StringIO()
        with (patch("deployment.analytics_legacy_0160_migration.os.getuid", return_value=0),
              patch("deployment.analytics_legacy_0160_migration.os.geteuid", return_value=0),
              patch("deployment.analytics_legacy_0160_migration.sys.argv", ["operator", "--preflight", "d" * 40]),
              patch("deployment.analytics_legacy_0160_migration._preflight", side_effect=OSError("secret path")),
              patch("sys.stderr", output)):
            self.assertEqual(main(), 3)
        self.assertIn("operation=preflight category=OSError", output.getvalue())
        self.assertNotIn("secret", output.getvalue())

    def test_probe_rejects_large_output_without_buffering_it(self):
        def noisy(args, **kwargs):
            os.write(kwargs["stdout"], b"M05_LEGACY_UID991_ACTIVE_IMAGE_ROUTE_PASS" + b" " * 200000)
            os.write(kwargs["stderr"], b"x" * 200000)
            return SimpleNamespace(returncode=0)
        with patch("deployment.analytics_legacy_0160_migration.subprocess.run", side_effect=noisy):
            with self.assertRaises(ValueError):
                _live_uid991_route(Path("/reviewed"))

    def test_failure_or_unknown_database_replay_result_denied(self):
        for key,value in (("pass",False),("database_unchanged",False),
                          ("replay_unchanged",False),("pass",1),
                          ("extra_flag",True)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                changed=copy.deepcopy(self.base)
                changed["result"][key]=value
                self.accept(changed)

    def test_root_import_must_refuse_user_worktree_and_wrong_operator_location(self):
        # A root process must not import source from this DEV user checkout.
        import os
        with patch("deployment.analytics_legacy_0160_migration.os.getuid",return_value=0), patch(
            "deployment.analytics_legacy_0160_migration.os.geteuid",return_value=0
        ), patch(
            "deployment.analytics_legacy_0160_migration.os.getgid",return_value=0
        ), patch(
            "deployment.analytics_legacy_0160_migration.os.getegid",return_value=0
        ):
            for path in (
                "/home/omnigpt/repos/omnilyzer-platform/deployment/analytics_legacy_0160_migration.py",
                "/usr/local/libexec/analytics_legacy_0160_migration.py",
                "/opt/omnilyzer/deployment/analytics-app-release-notasha/deployment/analytics_legacy_0160_migration.py",
            ):
                with self.subTest(path=path),self.assertRaises(ValueError):
                    _review_root_installed_operator_path(path,"d"*40)

    def test_root_operator_source_commit_never_defaults_or_accepts_unpinned_sha(self):
        with patch("deployment.analytics_legacy_0160_migration.os.getuid",return_value=0), patch(
            "deployment.analytics_legacy_0160_migration.os.geteuid",return_value=0
        ), patch("deployment.analytics_legacy_0160_migration.os.getgid",return_value=0), patch(
            "deployment.analytics_legacy_0160_migration.os.getegid",return_value=0
        ):
            for sha in ("", "main", "0"*40, "A"*40, "f"*39, "f"*40+"/tmp"):
                with self.subTest(source_sha=sha),self.assertRaises(ValueError):
                    _review_root_installed_operator_path(
                        "/usr/local/libexec/omnilyzer-m05-legacy-0160-migration.py",sha,
                    )

    def test_exact_separately_installed_root_operator_accepts_only_immutable_source(self):
        sha = "d" * 40
        script = Path("/usr/local/libexec/omnilyzer-m05-legacy-0160-migration.py")
        source = Path("/opt/omnilyzer/deployment/analytics-app-release-" + sha)
        def verified_stat(path, bad=None):
            path = Path(path)
            if path == script:
                mode = stat.S_IFREG | 0o500
            elif path in (source / "deployment/analytics_route_journal.py",
                          source / "deployment/policy.py"):
                mode = stat.S_IFREG | 0o644
            else:
                mode = stat.S_IFDIR | 0o755
            uid,gid,links=0,0,1
            if bad is not None and path == bad[0]:
                updates=bad[1]
                mode=updates.get("mode",mode)
                uid=updates.get("uid",uid)
                gid=updates.get("gid",gid)
                links=updates.get("links",links)
            return SimpleNamespace(st_mode=mode,st_uid=uid,st_gid=gid,st_nlink=links)
        with (patch("deployment.analytics_legacy_0160_migration.os.getuid",return_value=0),
              patch("deployment.analytics_legacy_0160_migration.os.geteuid",return_value=0),
              patch("deployment.analytics_legacy_0160_migration.os.getgid",return_value=0),
              patch("deployment.analytics_legacy_0160_migration.os.getegid",return_value=0)):
            with patch("deployment.analytics_legacy_0160_migration.os.lstat",side_effect=verified_stat):
                self.assertEqual(_review_root_installed_operator_path(str(script),sha),source)
            for bad in (
                (script,{"mode":stat.S_IFREG|0o644}),
                (script,{"uid":1005}),
                (script,{"links":2}),
                (script,{"mode":stat.S_IFLNK|0o777}),
                (source,{"gid":991}),
                (source,{"mode":stat.S_IFDIR|0o775}),
                (source/"deployment/policy.py",{"mode":stat.S_IFREG|0o664}),
                (source/"deployment/analytics_route_journal.py",{"uid":991}),
                (source/"deployment/analytics_route_journal.py",{"links":2}),
            ):
                with self.subTest(bad=bad),patch(
                    "deployment.analytics_legacy_0160_migration.os.lstat",
                    side_effect=lambda path,bad=bad:verified_stat(path,bad)
                ),self.assertRaises(ValueError):
                    _review_root_installed_operator_path(str(script),sha)

    def test_non_root_migration_is_denied_without_existing_file_access(self):
        # Works under both GitHub native-root QA and unprivileged DEV QA.
        with patch("deployment.analytics_legacy_0160_migration.os.getuid",return_value=1005):
            with self.assertRaises(ValueError):
                _preflight()

    def test_no_source_only_apply_can_write_real_root_journal(self):
        # Reading or calling the operator through the connected UID1005 is
        # a *negative* path; its mandatory root guard stops before any writes.
        with (patch("deployment.analytics_legacy_0160_migration.os.getuid",return_value=1005),
              patch("deployment.analytics_legacy_0160_migration.sys.argv",
                    ["operator", "--apply", "d" * 40]),
              patch("deployment.analytics_legacy_0160_migration._apply",
                    side_effect=AssertionError("nonroot may not write")) as writer):
            self.assertEqual(main(), 3)
            writer.assert_not_called()



class CertificateFilesystemPreflightTests(unittest.TestCase):
    """Check split mounts are denied before any root staging write."""

    def test_root_oat_and_uid991_route_must_have_same_device(self):
        from deployment import analytics_legacy_0160_migration as m
        from types import SimpleNamespace
        def device(path):
            return SimpleNamespace(st_dev=7 if path == m._OAT else 8)
        with patch.object(m.os, "lstat", side_effect=device):
            with self.assertRaises(ValueError):
                _require_same_certificate_filesystem()
        with patch.object(m.os, "lstat",
                          return_value=SimpleNamespace(st_dev=7)):
            self.assertIsNone(_require_same_certificate_filesystem())


class RootProtectedCertificatePublicationTests(unittest.TestCase):
    """Verify exact root-stage versus unprivileged destination boundaries."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="m05-root-stage-")
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.oat = base / "root-attestation"
        self.proofs = base / "uid991-executions"
        self.oat.mkdir(mode=0o700)
        self.proofs.mkdir(mode=0o700)
        self.oat_fd = os.open(self.oat, os.O_RDONLY | os.O_DIRECTORY)
        self.proofs_fd = os.open(self.proofs, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.oat_fd)
        self.addCleanup(os.close, self.proofs_fd)
        from deployment.analytics_legacy_0160_migration import CERTIFICATE_NAME
        self.name = CERTIFICATE_NAME
        self.stage = "." + self.name + ".pending"

    def run_publish(self, payload: bytes):
        # Test process cannot chown to UID0. Match to current test UID/GID,
        # then independently test file placement and publication sequencing.
        return _publish_root_protected_certificate(
            self.oat_fd, self.proofs_fd, payload,
            uid=os.getuid(), gid=os.getgid(),
        )

    def test_staged_inode_stays_outside_uid991_directory_until_final(self):
        real_link = os.link
        observed = []

        def observe_link(src, dst, **kwargs):
            self.assertEqual(kwargs["src_dir_fd"], self.oat_fd)
            self.assertEqual(kwargs["dst_dir_fd"], self.proofs_fd)
            self.assertTrue((self.oat / self.stage).is_file())
            self.assertFalse((self.proofs / self.stage).exists())
            real_link(src, dst, **kwargs)
            self.assertEqual((self.proofs / self.name).stat().st_nlink, 2)
            observed.append("source-protected-final-not-authoritative")

        with patch("deployment.analytics_legacy_0160_migration.os.link",
                   side_effect=observe_link):
            self.run_publish(b"test-only-canonical-bytes")
        self.assertEqual(observed, ["source-protected-final-not-authoritative"])
        self.assertFalse((self.oat / self.stage).exists())
        self.assertEqual((self.proofs / self.name).stat().st_nlink, 1)
        self.assertEqual((self.proofs / self.name).read_bytes(),
                         b"test-only-canonical-bytes")

    def _assert_post_unlink_sync_failure_remains_denied(self, failure_index):
        """An error after unlink may never leave a reader-accepted HOLD."""
        real_unlink = os.unlink
        real_fsync = os.fsync
        phases = {"after_unlink": False, "syncs": 0}
        def observe_unlink(path, **kwargs):
            result = real_unlink(path, **kwargs)
            if path == self.stage and kwargs.get("dir_fd") == self.oat_fd:
                phases["after_unlink"] = True
            return result
        def fail_one_sync(fd):
            if phases["after_unlink"]:
                phases["syncs"] += 1
                if phases["syncs"] == failure_index:
                    raise OSError("injected post-unlink sync failure")
            return real_fsync(fd)
        with (patch("deployment.analytics_legacy_0160_migration.os.unlink",
                    side_effect=observe_unlink),
              patch("deployment.analytics_legacy_0160_migration.os.fsync",
                    side_effect=fail_one_sync),
              self.assertRaises(OSError)):
            self.run_publish(b"test-only-canonical-bytes")
        self.assertGreaterEqual(phases["syncs"], failure_index)
        if (self.proofs / self.name).exists():
            # The root-held pending hardlink prevents UID991 from accepting
            # an otherwise complete but uncommitted visible certificate.
            self.assertEqual((self.proofs / self.name).stat().st_nlink, 2)
            self.assertTrue((self.oat / self.stage).exists())
        else:
            self.assertFalse((self.proofs / self.name).exists())

    def test_post_unlink_oat_sync_failure_is_non_authoritative(self):
        self._assert_post_unlink_sync_failure_remains_denied(1)

    def test_post_unlink_proofs_sync_failure_is_non_authoritative(self):
        self._assert_post_unlink_sync_failure_remains_denied(2)

    def test_failed_sync_keeps_authoritative_final_name_absent(self):
        real_sync = os.fsync
        def fail_first(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("simulated staging fsync failure")
            return real_sync(fd)
        with patch("deployment.analytics_legacy_0160_migration.os.fsync",
                   side_effect=fail_first), self.assertRaises(OSError):
            self.run_publish(b"test-only-canonical-bytes")
        self.assertFalse((self.proofs / self.name).exists())
        self.assertTrue((self.oat / self.stage).is_file())
        with self.assertRaises(FileExistsError):
            self.run_publish(b"test-only-canonical-bytes")


class FullCertificateApplyTests(unittest.TestCase):
    """Full CLI/apply and actual reader; only root identities/preflight simulated.

    All files, locks, links and fsync run on the test user's disposable tree.
    Native ownership tests separately cover the protected runtime metadata.
    """

    def test_apply_success_has_reader_accepted_certificate(self):
        self.check_apply()

    def test_final_route_fsync_failure_holds_without_accepted_certificate(self):
        self.check_apply(failure="sync")

    def test_final_executions_identity_failure_holds_without_accepted_certificate(self):
        self.check_apply(failure="identity")

    def check_apply(self, *, failure=None):
        from deployment import analytics_legacy_0160_migration as migration
        from deployment.analytics_route_journal import (
            AnalyticsRouteJournal, read_root_legacy_certificate,
            Legacy0160AuthorityUnavailable, CERTIFICATE_NAME,
        )
        from deployment.tests.test_analytics_legacy_0160_attestation import certificate
        uid, gid = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory(prefix="m05-full-root-apply-") as temp:
            route, oat = Path(temp)/"route", Path(temp)/"oat"
            route.mkdir(mode=0o700); oat.mkdir(mode=0o700)
            proofs=route/"executions"; proofs.mkdir(mode=0o700)
            real_stat, real_fstat, real_lstat, real_sync = os.stat, os.fstat, os.lstat, os.fsync
            ids={real_stat(route).st_ino:(991,991), real_stat(proofs).st_ino:(991,991),
                 real_stat(oat).st_ino:(0,0)}
            state={"reader":False,"syncs":0,"identities":0}
            def metadata(st):
                owner=ids.get(st.st_ino)
                if owner is None and state["reader"] and stat.S_ISREG(st.st_mode): owner=(0,991)
                if owner is None: return st
                values={name:getattr(st,name) for name in dir(st) if name.startswith('st_')}
                return SimpleNamespace(**{**values,'st_uid':owner[0],'st_gid':owner[1]})
            def named(path,*args,**kwargs):
                st=real_stat(path,*args,**kwargs)
                if path=="executions" and "dir_fd" in kwargs:
                    state["identities"]+=1
                    if failure=="identity" and state["identities"]==2:
                        return SimpleNamespace(st_dev=st.st_dev,st_ino=st.st_ino+1,st_mode=st.st_mode)
                return metadata(st)
            def sync(fd):
                if real_fstat(fd).st_ino==real_stat(route).st_ino:
                    state["syncs"]+=1
                    if failure=="sync" and state["syncs"]==2:
                        raise OSError("injected final route fsync")
                return real_sync(fd)
            def publish(oat_fd,proofs_fd,payload):
                return _publish_root_protected_certificate(oat_fd,proofs_fd,payload,uid=uid,gid=gid)
            with ExitStack() as stack:
                for name,value in (("_ROUTE",route),("_OAT",oat),("_TRANSACTION",route/"transaction.json")):
                    stack.enter_context(patch.object(migration,name,value))
                stack.enter_context(patch.object(migration,"_read_file",return_value=b"exact prior intent"))
                stack.enter_context(patch.object(migration,"_held_replay_evidence",side_effect=lambda:nullcontext("finished")))
                stack.enter_context(patch.object(migration,"_preflight",return_value=(certificate(),b"exact prior intent")))
                stack.enter_context(patch.object(migration,"_review_root_installed_operator_path",
                    return_value=migration._ROOT_INSTALL_BASE/("analytics-app-release-"+"d"*40)))
                stack.enter_context(patch.object(migration,"_publish_root_protected_certificate",side_effect=publish))
                stack.enter_context(patch.object(os,"fstat",side_effect=lambda fd:metadata(real_fstat(fd))))
                stack.enter_context(patch.object(os,"lstat",side_effect=lambda *a,**k:metadata(real_lstat(*a,**k))))
                stack.enter_context(patch.object(os,"stat",side_effect=named))
                stack.enter_context(patch.object(os,"fsync",side_effect=sync))
                stack.enter_context(patch("sys.argv",["operator","--apply","d"*40]))
                stack.enter_context(patch("sys.stdout",new_callable=StringIO))
                self.assertEqual(main(),3 if failure else 0)
                self.assertGreaterEqual(state["syncs"],2)
                self.assertEqual((proofs/CERTIFICATE_NAME).exists(),failure is None)
                state["reader"]=True
                journal=AnalyticsRouteJournal(str(route),expected_uid=991,expected_gid=991)
                for name in ("getuid","geteuid","getgid","getegid"):
                    stack.enter_context(patch.object(os,name,return_value=991))
                if failure:
                    with self.assertRaises(Legacy0160AuthorityUnavailable):
                        read_root_legacy_certificate(journal,legacy_intent())
                else:
                    self.assertEqual(read_root_legacy_certificate(journal,legacy_intent()),certificate())


class RootReplayPublicationLockTests(unittest.TestCase):
    """Disposable real SQLite proves a reader holds the old JTI invariant."""

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="m05-replay-lock-")
        self.addCleanup(self.temp.cleanup)
        from deployment.replay_sqlite import SQLiteReplayGuard
        from deployment.tests.test_replay_sqlite import NOW
        self.path=Path(self.temp.name)/"replay.sqlite3"
        self.path.parent.chmod(0o2770)
        self.guard=SQLiteReplayGuard(self.path, expected_directory_uid=os.getuid(),
                                    expected_directory_gid=os.getgid(), current_time=lambda: NOW)
        self.guard.initialize()
        for jti, run, request in (("old",43838827603,"a"*64), ("failed",44890393889,"b"*64)):
            binding=dict(request_hash=request, run_id=run, run_attempt=1)
            self.guard.consume(jti, expires_at=NOW+100, **binding)
            if jti == "old":
                self.guard.begin_execution(jti, **binding)
                self.guard.finish_execution(jti, **binding)

    def bind(self):
        from contextlib import ExitStack
        stack=ExitStack()
        stack.enter_context(patch("deployment.analytics_legacy_0160_migration._REPLAY",self.path))
        stack.enter_context(patch("deployment.replay_sqlite.SQLiteReplayGuard",return_value=self.guard))
        return stack

    def test_valid_store_is_read_only_and_reports_absent_or_finished(self):
        before=self.path.read_bytes()
        with self.bind(), _held_replay_evidence() as observed:
            self.assertEqual(observed,"finished")
        self.assertEqual(self.path.read_bytes(),before)
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("DELETE FROM consumptions WHERE github_run_id=43838827603")
        with self.bind(), _held_replay_evidence() as observed:
            self.assertEqual(observed,"absent")

    def test_invalid_mode_links_symlink_and_schema_are_rejected(self):
        original=self.path.read_bytes()
        for case in ("mode","directory","hardlink","symlink","schema","corruption"):
            with self.subTest(case=case):
                if case=="mode": self.path.chmod(0o600)
                if case=="directory": self.path.parent.chmod(0o770)
                other=self.path.parent.with_name(self.path.parent.name+'-other')
                if case=="hardlink": os.link(self.path,other)
                if case=="symlink":
                    self.path.rename(other)
                    self.path.symlink_to(other)
                if case=="schema":
                    with closing(sqlite3.connect(self.path)) as conn, conn: conn.execute("CREATE TABLE extra(value)")
                if case=="corruption": self.path.write_bytes(b"not SQLite")
                with self.bind(), self.assertRaises(ValueError):
                    with _held_replay_evidence(): pass
                if self.path.is_symlink(): self.path.unlink()
                if other.exists(): other.unlink()
                self.path.write_bytes(original)
                self.path.chmod(0o660)
                self.path.parent.chmod(0o2770)

    def test_wrong_owner_group_and_replaced_inode_rejected_before_yield(self):
        # Real inode metadata compared to deliberately mismatched runtime
        # identities, without replacing the guard's validation functions.
        for field in ("_uid", "_gid"):
            with self.subTest(field=field), self.bind(), patch.object(
                self.guard, field, getattr(self.guard,field)+1
            ), self.assertRaises(ValueError):
                with _held_replay_evidence(): self.fail("must not yield authority")

    def test_symlinked_authority_directory_is_rejected(self):
        original=self.path.parent
        renamed=original.with_name(original.name+"-original")
        original.rename(renamed)
        original.symlink_to(renamed, target_is_directory=True)
        try:
            with self.bind(), self.assertRaises(ValueError):
                with _held_replay_evidence(): self.fail("symlinked directory admitted")
        finally:
            original.unlink()
            renamed.rename(original)

    def test_database_replacement_during_guard_is_rejected(self):
        with self.bind(), self.assertRaises(ValueError):
            with _held_replay_evidence():
                replacement=self.path.with_name("replacement")
                replacement.write_bytes(self.path.read_bytes())
                replacement.chmod(0o660)
                os.replace(replacement,self.path)

    def test_stale_writer_commit_is_rejected_while_certificate_guard_active(self):
        with self.bind(), _held_replay_evidence() as previous:
            self.assertEqual(previous,"finished")
            writer=sqlite3.connect(self.path,timeout=0,isolation_level=None)
            self.addCleanup(writer.close)
            writer.execute("BEGIN IMMEDIATE")
            writer.execute("UPDATE consumptions SET status='executing' "
                           "WHERE github_run_id=44890393889")
            with self.assertRaises(sqlite3.OperationalError):
                writer.execute("COMMIT")
            writer.execute("ROLLBACK")
        conn=sqlite3.connect(self.path)
        try:
            self.assertEqual(conn.execute("SELECT status FROM consumptions WHERE github_run_id=44890393889").fetchone(),("consumed",))
        finally:
            conn.close()

    def test_changed_consumption_and_wal_mode_hard_hold(self):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("UPDATE consumptions SET status='finished' "
                         "WHERE github_run_id=44890393889")
        with self.bind(), self.assertRaises(ValueError):
            with _held_replay_evidence():
                pass
        class WalModeConnection:
            def execute(self, statement, *args):
                if statement == "PRAGMA journal_mode":
                    return self
                return self
            def fetchone(self):
                return ("wal",)
            def close(self):
                pass
        with self.bind(), patch(
            "deployment.analytics_legacy_0160_migration.sqlite3.connect",
            return_value=WalModeConnection()
        ), self.assertRaises(ValueError):
            with _held_replay_evidence():
                pass


def main_root_uid():
    import os
    return os.getuid()


if __name__=="__main__":
    unittest.main()
