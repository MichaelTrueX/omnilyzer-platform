"""M05 source-only cutover tests; NEVER run a privileged root switch.

All systemd/file mutation operations are mocked; read-only fixtures are real
Git-reviewed 330f config bytes and derived pinned cfc payloads.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
import stat
import tempfile
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

REPO_OPERATOR = Path(__file__).resolve().parents[1] / "operators/m05_legacy_recovery_cutover_cfc.py"
MODULE_PATH = REPO_OPERATOR if REPO_OPERATOR.exists() else Path(__file__).with_name(
    "root-recovery-cutover-cfc-reviewed.py"
)
spec = importlib.util.spec_from_file_location("m05_cfc_recovery_review", MODULE_PATH)
m = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(m)


class PinnedSourceConfigTests(unittest.TestCase):
    def test_exact_four_current_root_preimages_and_derived_payloads(self):
        root = Path("/home/omnigpt/repos/omnilyzer-platform")
        old_handoff = root / ".m05-ordinary-dev-review-handoff-330f-20261121/payload"
        # The existing private handoff is bound by the operator, not by
        # this test file's source checkout location.
        new_handoff = m.REVIEW
        if not new_handoff.is_dir():
            self.skipTest("Requires exact private DEV cutover payload")
        self.assertEqual(len(m.PLAN), 4)
        for name, expected_target_sha, _, _ in m.PLAN:
            with self.subTest(file=name):
                old = (old_handoff / name.lstrip("/")).read_bytes()
                new = (new_handoff / name.lstrip("/")).read_bytes()
                self.assertEqual(hashlib.sha256(old).hexdigest(), m.EXPECTED_OLD[name])
                self.assertEqual(hashlib.sha256(new).hexdigest(), expected_target_sha)
                self.assertNotEqual(old, new)
                if name.endswith(".json"):
                    a,b=json.loads(old),json.loads(new)
                    self.assertEqual(set(a),set(b))
                    self.assertEqual({key for key in a if a[key]!=b[key]},
                                     {"reviewed_installed_commit","source_sha256"})
                    self.assertEqual(a["reviewed_installed_commit"], m.ORIGINAL_SOURCE)
                    self.assertEqual(b["reviewed_installed_commit"], m.SHA)
                    self.assertEqual(a["expected_workflow_sha"],b["expected_workflow_sha"])
                    self.assertEqual(a["expected_workflow_sha"],
                                     "630db1ae5a05a691493764637e066e487f52f599")
                    self.assertEqual(len(a["source_sha256"]),26)
                    self.assertEqual(len(b["source_sha256"]),26)
                    self.assertEqual({k for k in a["source_sha256"]
                                      if a["source_sha256"][k]!=b["source_sha256"][k]},
                                     {"deployment/analytics_executor.py",
                                      "deployment/analytics_route_journal.py"})
                    # The exact reviewed manifest, not only the set of
                    # changed keys, is the authority for each new file hash.
                    manifest=json.loads(m.MANIFEST.read_bytes())
                    for relative, digest in manifest["replacement_sha256"].items():
                        self.assertEqual(b["source_sha256"][relative], digest)
                else:
                    self.assertEqual(new, old.replace(m.OLD_ROOT.encode(),
                                                       m.NEW_ROOT.encode()))
        broker, executor=m.PLAN[0][0],m.PLAN[1][0]
        self.assertEqual((new_handoff/broker.lstrip("/")).read_bytes(),
                         (new_handoff/executor.lstrip("/")).read_bytes())

    def test_nonroot_must_refuse_both_actions(self):
        with patch.object(m.os,"getuid",return_value=1005):
            for action in ("--preflight", "--switch", "--preflight-boot", "--switch-boot"):
                with self.subTest(action=action),self.assertRaises(PermissionError):
                    m.main([action])


class FailClosedServiceTransitionTests(unittest.TestCase):
    def test_known_failed_socket_allowed_only_with_exact_incident_state(self):
        expected={
            (m.SOCKET,"ActiveState"):"failed",
            (m.SOCKET,"Result"):"service-start-limit-hit",
            (m.EXECUTOR,"ActiveState"):"failed",
            (m.EXECUTOR,"Result"):"exit-code",
        }
        def query(command,**kwargs):
            _,action,unit,_,key,_=command
            assert action=="show"
            return Mock(stdout=expected[(unit,key)]+"\n",returncode=0)
        def unit_state(unit):
            return unit in (m.BROKER,"omnilyzer-analytics-loopback.service")
        with patch.object(m,"active",side_effect=unit_state),patch.object(
            m.subprocess,"run",side_effect=query
        ):
            self.assertIsNone(m.existing_failed_executor_boundary())
        for unit,key in expected:
            bad=dict(expected);bad[(unit,key)]="active"
            def changed(command,**kwargs):
                return Mock(stdout=bad[(command[2],command[4])]+"\n",returncode=0)
            with self.subTest(unit=unit,key=key),patch.object(m,"active",side_effect=unit_state),patch.object(
                m.subprocess,"run",side_effect=changed
            ),self.assertRaises(ValueError):
                m.existing_failed_executor_boundary()

    def test_no_root_certificate_halts_before_any_service_change(self):
        with patch.object(m,"existing_failed_executor_boundary"),patch.object(
            m,"stable_legacy_state",side_effect=ValueError("no root attest")
        ),patch.object(m,"journal") as j,patch.object(m,"systemctl") as systemctl:
            with self.assertRaises(ValueError):
                m.cutover(tuple())
            j.assert_not_called()
            systemctl.assert_not_called()

    def test_successful_source_switch_resets_failed_socket_only_after_attestation(self):
        events=[]
        def syst(*args):
            events.append(("systemctl",)+args)
        def switch(path,new,*,gid,mode):
            events.append(("atomic",str(path),hashlib.sha256(new).hexdigest()))
        def is_active(unit):
            return unit != m.EXECUTOR
        original=((Path("/etc/file1"),b"old1",b"new1",0o640,990),
                  (Path("/etc/file2"),b"old2",b"new2",0o640,991))
        with patch.object(m,"fsync_rollback_custody"),patch.object(m,"existing_failed_executor_boundary",side_effect=lambda:events.append(("incident",))),patch.object(
            m,"stable_legacy_state",side_effect=lambda:events.append(("attested",))
        ),patch.object(m,"journal",side_effect=lambda x:events.append(("journal",))),patch.object(
            m,"systemctl",side_effect=syst
        ),patch.object(m,"atomic_replace",side_effect=switch),patch.object(
            m,"active",side_effect=is_active
        ),patch.object(m,"verify_service_selection",side_effect=lambda x:events.append(("verified",x))),patch.object(
            m,"write_exclusive",side_effect=lambda *a,**k:events.append(("receipt",))
        ):
            m.cutover(original)
        self.assertLess(events.index(("attested",)),events.index(("journal",)))
        self.assertLess(events.index(("journal",)),events.index(("systemctl","stop",m.BROKER)))
        self.assertLess(events.index(("systemctl","daemon-reload")),events.index(("systemctl","reset-failed",m.EXECUTOR)))
        self.assertLess(events.index(("systemctl","reset-failed",m.SOCKET)),events.index(("systemctl","start",m.SOCKET)))
        self.assertEqual(events[-1],("receipt",))
        self.assertIn(("verified",m.NEW_ROOT),events)

    def test_failed_new_socket_keeps_old_signed_root_and_socket_failclosed(self):
        events=[]
        calls={"new_start_socket":0}
        def syst(*args):
            events.append(("systemctl",)+args)
            if args==("start",m.SOCKET):
                calls["new_start_socket"]+=1
                raise RuntimeError("simulated new socket cannot start")
        original=((Path("/etc/file1"),b"old1",b"new1",0o640,990),
                  (Path("/etc/file2"),b"old2",b"new2",0o640,991))
        def atomic(path,payload,*,gid,mode):
            events.append(("atomic",str(path),payload))
        with patch.object(m,"fsync_rollback_custody"),patch.object(m,"existing_failed_executor_boundary"),patch.object(
            m,"stable_legacy_state"
        ),patch.object(m,"journal"),patch.object(m,"systemctl",side_effect=syst),patch.object(
            m,"atomic_replace",side_effect=atomic
        ),patch.object(m,"active",side_effect=lambda unit:unit not in (m.EXECUTOR,m.SOCKET)),patch.object(
            m,"checked_read",side_effect=lambda path,**kw: b"old1" if str(path)=="/etc/file1" else b"old2"
        ),patch.object(m,"verify_service_selection",side_effect=lambda x:events.append(("verified",x))
        ),patch.object(m,"write_exclusive",side_effect=lambda *a,**k:events.append(("receipt",))):
            with self.assertRaises(RuntimeError):
                m.cutover(original)
        self.assertEqual(calls["new_start_socket"],1)
        self.assertEqual([x[2] for x in events if x[0]=="atomic" and x[1]=="/etc/file1"],
                         [b"new1",b"old1"])
        self.assertEqual([x[2] for x in events if x[0]=="atomic" and x[1]=="/etc/file2"],
                         [b"new2",b"old2"])
        self.assertEqual(events[-1],("receipt",))
        self.assertIn(("verified",m.OLD_ROOT),events)
        self.assertIn(("systemctl","start",m.BROKER),events)
        self.assertNotIn(("systemctl","reset-failed",m.EXECUTOR,"retry"),events)

    def test_partial_rollback_never_misreports_old_signed_runtime_as_restored(self):
        events=[]
        old=((Path("/etc/file1"),b"old1",b"new1",0o640,990),
             (Path("/etc/file2"),b"old2",b"new2",0o640,991))
        def system(*args):
            events.append(("systemctl",)+args)
            if args==("start",m.SOCKET):
                raise RuntimeError("simulated new socket failure")
        def atomic(path,payload,*,gid,mode):
            events.append(("atomic",str(path),payload))
            if str(path)=="/etc/file2" and payload==b"old2":
                raise OSError("simulated second rollback write failure")
        def receipt(path,data,**kwargs):
            events.append(("receipt",Path(path).name))
        with patch.object(m,"fsync_rollback_custody"),patch.object(
            m,"existing_failed_executor_boundary"
        ),patch.object(m,"stable_legacy_state"),patch.object(m,"journal"),patch.object(
            m,"systemctl",side_effect=system
        ),patch.object(m,"atomic_replace",side_effect=atomic),patch.object(
            m,"active",side_effect=lambda unit:unit not in (m.EXECUTOR,m.SOCKET)
        ),patch.object(m,"verify_service_selection") as verify,patch.object(
            m,"write_exclusive",side_effect=receipt
        ):
            with self.assertRaisesRegex(RuntimeError,"M05_CFC_ROLLBACK_UNVERIFIED_HOLD"):
                m.cutover(old)
            verify.assert_not_called()
        self.assertIn(("receipt","ROLLBACK_UNVERIFIED_HOLD"),events)
        self.assertNotIn(("receipt","ROLLBACK_TO_330F_FAILCLOSED"),events)
        self.assertNotIn(("systemctl","start",m.BROKER),events[events.index(("systemctl","daemon-reload"))+1:])

    def test_successful_restore_requires_old_byte_content_verification(self):
        old=((Path("/etc/file1"),b"old1",b"new1",0o640,990),)
        events=[]
        def system(*args):
            events.append(args)
            if args==("start",m.SOCKET):
                raise RuntimeError("new socket failed")
        with patch.object(m,"fsync_rollback_custody"),patch.object(
            m,"existing_failed_executor_boundary"
        ),patch.object(m,"stable_legacy_state"),patch.object(m,"journal"),patch.object(
            m,"systemctl",side_effect=system
        ),patch.object(m,"atomic_replace"),patch.object(
            m,"active",side_effect=lambda unit:unit not in (m.EXECUTOR,m.SOCKET)
        ),patch.object(m,"checked_read",return_value=b"tampered"),patch.object(
            m,"write_exclusive"
        ) as marker,patch.object(m,"verify_service_selection") as verified:
            with self.assertRaisesRegex(RuntimeError,"M05_CFC_ROLLBACK_UNVERIFIED_HOLD"):
                m.cutover(old)
            verified.assert_not_called()
            self.assertEqual(marker.call_args[0][0].name,"ROLLBACK_UNVERIFIED_HOLD")

    def test_unexpected_user_or_commands_never_mutate(self):
        with patch.object(m.os,"getuid",return_value=1005),patch.object(m,"systemctl") as ctl:
            with self.assertRaises(PermissionError):
                m.main(["--switch"])
            with self.assertRaises(ValueError):
                m.main(["--retry"])
            ctl.assert_not_called()


class RecoveredBootBoundaryTests(unittest.TestCase):
    """Boot recovery is a distinct root-receipted mode, not inactive fallback."""

    def states(self):
        return {unit: dict(zip(('ActiveState', 'SubState', 'Result', 'UnitFileState'), values))
                for unit, values in (
                    (m.BROKER, ('inactive', 'dead', 'success', 'static')),
                    (m.EXECUTOR, ('inactive', 'dead', 'success', 'static')),
                    (m.SOCKET, ('inactive', 'dead', 'success', 'disabled')),
                    ('omnilyzer-analytics-loopback.service', ('active', 'running', 'success', 'enabled')))}

    def query(self, states):
        return lambda args, **kw: Mock(stdout='\n'.join(
            key + '=' + value for key, value in states[args[2]].items()))

    def root_evidence(self, path, **kw):
        if path == m.BOOT_CUSTODY / 'BASELINE_RECOVERED.json':
            return b'receipt'
        if path == m.BOOT_SUPERVISOR:
            # The exact reviewed supervisor is 17505 bytes, larger than the
            # config reader's default. Keep the exception local to code.
            size = (REPO_OPERATOR.parents[1] / 'analytics_loopback_successor_supervisor.py').stat().st_size
            if not size <= kw.get('maximum', 16384) <= 32768:
                raise ValueError('supervisor exceeds configuration-only bound')
            return b'supervisor'
        raise AssertionError('unexpected root evidence')

    def sha(self, raw):
        return m.BOOT_RECEIPT_SHA if raw == b'receipt' else m.BOOT_SUPERVISOR_SHA

    def test_exact_root_receipt_supervisor_and_closed_unit_states_required(self):
        for changed in (None, *( (u,k) for u in self.states() for k in self.states()[u])):
            states = self.states()
            if changed:
                states[changed[0]][changed[1]] = 'unexpected'
            with self.subTest(changed=changed), patch.object(m, 'parent_trusted'), \
                    patch.object(Path, 'lstat', return_value=SimpleNamespace(
                        st_mode=stat.S_IFDIR|0o700, st_uid=0, st_gid=0)), \
                    patch.object(m, 'checked_read', side_effect=self.root_evidence), \
                    patch.object(m, 'sha', side_effect=self.sha), \
                    patch.object(m.subprocess, 'run', side_effect=self.query(states)):
                if changed:
                    with self.assertRaises(ValueError):
                        m.recovered_boot_executor_boundary()
                else:
                    self.assertIsNone(m.recovered_boot_executor_boundary())

    def test_missing_or_changed_receipt_denies_before_service_queries(self):
        with patch.object(m, 'parent_trusted'), patch.object(Path, 'lstat', return_value=SimpleNamespace(
                st_mode=stat.S_IFDIR|0o700, st_uid=0, st_gid=0)), \
                patch.object(m, 'checked_read', return_value=b'changed'), \
                patch.object(m.subprocess, 'run') as command:
            with self.assertRaisesRegex(ValueError, 'receipt unavailable'):
                m.recovered_boot_executor_boundary()
            command.assert_not_called()

    def test_boot_mode_does_not_reset_failed_state_and_still_requires_attestation(self):
        events=[]
        with patch.object(m, 'recovered_boot_executor_boundary'), \
                patch.object(m, 'existing_failed_executor_boundary', side_effect=AssertionError('old mode')), \
                patch.object(m, 'stable_legacy_state', side_effect=lambda: events.append(('attested',))), \
                patch.object(m, 'journal', side_effect=lambda x: events.append(('journal',))), \
                patch.object(m, 'systemctl', side_effect=lambda *a: events.append(a)), \
                patch.object(m, 'active', side_effect=lambda u:u!=m.EXECUTOR), \
                patch.object(m, 'verify_service_selection'), patch.object(m, 'write_exclusive'), \
                patch.object(m, 'fsync_rollback_custody'):
            m.cutover((), recovered_boot=True)
        self.assertLess(events.index(('attested',)),events.index(('journal',)))
        self.assertNotIn(('reset-failed',m.EXECUTOR),events)
        self.assertNotIn(('reset-failed',m.SOCKET),events)
        self.assertIn(('start',m.SOCKET),events)
        self.assertIn(('start',m.BROKER),events)
        with patch.object(m,'recovered_boot_executor_boundary'), \
                patch.object(m,'stable_legacy_state',side_effect=ValueError('no certificate')), \
                patch.object(m,'journal') as journal,patch.object(m,'systemctl') as ctl:
            with self.assertRaisesRegex(ValueError,'no certificate'):
                m.cutover((),recovered_boot=True)
            journal.assert_not_called();ctl.assert_not_called()

    def test_boot_rollback_preserves_inactive_broker_and_original_socket(self):
        events=[]
        def command(*args):
            events.append(args)
            if args==('start',m.SOCKET):
                raise RuntimeError('new socket failed')
        with patch.object(m,'recovered_boot_executor_boundary') as boundary, \
                patch.object(m,'stable_legacy_state'),patch.object(m,'journal'), \
                patch.object(m,'systemctl',side_effect=command), \
                patch.object(m,'active',side_effect=lambda u:u=='omnilyzer-analytics-loopback.service'), \
                patch.object(m,'verify_service_selection'),patch.object(m,'write_exclusive') as marker, \
                patch.object(m,'fsync_rollback_custody'):
            with self.assertRaisesRegex(RuntimeError,'new socket failed'):
                m.cutover((),recovered_boot=True)
            self.assertEqual(boundary.call_count,2)
            self.assertEqual(marker.call_args.args[0].name,'ROLLBACK_TO_330F_BOOT_BASELINE')
        self.assertNotIn(('start',m.BROKER),events)
        self.assertNotIn(('reset-failed',m.EXECUTOR),events)

    def test_boot_rollback_rejects_changed_afterstate_instead_of_claiming_success(self):
        with patch.object(m,'recovered_boot_executor_boundary',side_effect=[None,ValueError('afterstate')]), \
                patch.object(m,'stable_legacy_state'),patch.object(m,'journal'), \
                patch.object(m,'systemctl',side_effect=lambda *a: (_ for _ in ()).throw(RuntimeError('new socket failed'))
                             if a==('start',m.SOCKET) else None), \
                patch.object(m,'active',return_value=False),patch.object(m,'verify_service_selection'), \
                patch.object(m,'write_exclusive') as marker,patch.object(m,'fsync_rollback_custody'):
            with self.assertRaisesRegex(RuntimeError,'M05_CFC_ROLLBACK_UNVERIFIED_HOLD'):
                m.cutover((),recovered_boot=True)
            self.assertEqual(marker.call_args.args[0].name,'ROLLBACK_UNVERIFIED_HOLD')

    def test_historical_mode_never_falls_back_to_boot_or_accepts_truthy_mode_flag(self):
        with patch.object(m,'existing_failed_executor_boundary',side_effect=ValueError('old denied')), \
                patch.object(m,'recovered_boot_executor_boundary') as boot, \
                patch.object(m,'journal') as journal:
            with self.assertRaisesRegex(ValueError,'old denied'):
                m.cutover(())
            with self.assertRaisesRegex(ValueError,'invalid recovery boundary'):
                m.cutover((),recovered_boot=1)
            boot.assert_not_called();journal.assert_not_called()

    def test_workflow_rotation_changes_only_exact_preapproved_revision(self):
        old={'expected_workflow_sha':'630db1ae5a05a691493764637e066e487f52f599',
             'broker_uid':990,'executor_uid':991,'cosign_version':'v3.1.2',
             'sigstore_trusted_root_sha256':'a'*64}
        desired={**old,'expected_workflow_sha':m.BOOT_WORKFLOW}
        encode=lambda x:json.dumps(x).encode()
        self.assertIsNone(m.verify_shared_workflow_delta(encode(old),encode(desired)))
        for changed in ({'broker_uid':0},{'executor_uid':0},{'cosign_version':'other'},
                        {'sigstore_trusted_root_sha256':'b'*64},
                        {'expected_workflow_sha':'f'*40},{'extra':True}):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                m.verify_shared_workflow_delta(encode(old),encode({**desired,**changed}))
        with self.assertRaises(ValueError):
            m.verify_shared_workflow_delta(encode(desired),encode(desired))

    def test_boot_plan_keeps_historical_inputs_and_three_role_separation(self):
        self.assertEqual(len(m.PLAN),4)
        self.assertEqual(len(m.BOOT_PLAN),5)
        self.assertNotEqual(m.BOOT_REVIEW,m.REVIEW)
        roles={name:gid for name,_,_,gid in m.BOOT_PLAN}
        self.assertEqual(roles[m.CORE_BROKER_CONFIG],990)
        self.assertEqual(roles['/etc/omnilyzer/deployment/broker/analytics.json'],990)
        self.assertEqual(roles['/etc/omnilyzer/deployment/dev/analytics-executor.json'],991)
        self.assertEqual(m.BOOT_PLAN[2:4],m.PLAN[2:4])

    def test_prepared_boot_payloads_match_hashes_and_existing_parsers(self):
        if not m.BOOT_REVIEW.is_dir():
            self.skipTest('actual DEV review-only payloads unavailable locally')
        from deployment.analytics_executor_service_config import (
            parse_analytics_executor_service_config, AnalyticsInstalledAuthorityError)
        from deployment.broker_service_config import (
            parse_canonical_broker_service_configuration, BrokerServiceConfigurationError)
        for name,sha,mode,gid in m.BOOT_PLAN:
            path=m.BOOT_REVIEW/name.lstrip('/')
            raw=path.read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(),sha)
            self.assertEqual(path.stat().st_mode&0o777,0o400)
            if name==m.CORE_BROKER_CONFIG:
                cfg=parse_canonical_broker_service_configuration(raw)
                self.assertEqual(cfg.expected_workflow_sha,m.BOOT_WORKFLOW)
                self.assertEqual((cfg.broker_uid,cfg.executor_uid),(990,991))
                with self.assertRaises(BrokerServiceConfigurationError):
                    parse_canonical_broker_service_configuration(raw.rstrip(b'\n'))
            elif name.endswith('.json'):
                cfg=parse_analytics_executor_service_config(raw)
                self.assertEqual(cfg['expected_workflow_sha'],m.BOOT_WORKFLOW)
                self.assertEqual(cfg['reviewed_installed_commit'],m.SHA)
                with self.assertRaises(AnalyticsInstalledAuthorityError):
                    parse_analytics_executor_service_config(raw.rstrip(b'\n'))


class Docker29RecoveryTests(unittest.TestCase):
    """New exact failed-run recovery; no live source, service or replay mutation."""

    def test_reset_plan_skips_inactive_units_and_resets_only_exact_failures(self):
        stopped=dict(LoadState='loaded',ActiveState='inactive',SubState='dead',Result='success')
        with patch.object(m,'d29_unit_state',return_value=stopped),patch.object(m,'systemctl') as control:
            self.assertEqual(m.d29_failed_reset_plan(),())
            control.assert_not_called()
        failed=dict(LoadState='loaded',ActiveState='failed',SubState='failed',Result='exit-code')
        with patch.object(m,'d29_unit_state',return_value=failed):
            self.assertEqual(m.d29_failed_reset_plan(),(m.EXECUTOR,m.SOCKET,m.D29_LOOPBACK))
        for field,value in (('LoadState','not-found'),('ActiveState','active'),('Result','timeout')):
            bad={**failed,field:value}
            with self.subTest(field=field),patch.object(m,'d29_unit_state',return_value=bad),self.assertRaises(ValueError):
                m.d29_failed_reset_plan()

    def test_resume_requires_exact_previous_rollback_before_any_new_mutation(self):
        with ExitStack() as stack:
            stack.enter_context(patch('socket.gethostname',return_value='omnilyzerdev'))
            for fn in ('getuid','geteuid','getgid','getegid'):
                stack.enter_context(patch.object(m.os,fn,return_value=0))
            stack.enter_context(patch.object(m,'__file__',str(m.OPERATOR)))
            stack.enter_context(patch.object(Path,'lstat',return_value=SimpleNamespace(
                st_mode=stat.S_IFREG|0o500,st_uid=0,st_gid=0,st_nlink=1)))
            stack.enter_context(patch.object(m,'d29_previous_quiesced_rollback',side_effect=ValueError('original rollback changed')))
            recover=stack.enter_context(patch.object(m,'d29_recover'))
            with self.assertRaisesRegex(ValueError,'original rollback changed'):
                m.d29_main(['--resume-docker29'])
            recover.assert_not_called()

    def test_resume_uses_fresh_custody_and_restores_module_state_after_preflight(self):
        original=m.D29_CUSTODY
        with ExitStack() as stack:
            stack.enter_context(patch('socket.gethostname',return_value='omnilyzerdev'))
            for fn in ('getuid','geteuid','getgid','getegid'):
                stack.enter_context(patch.object(m.os,fn,return_value=0))
            stack.enter_context(patch.object(m,'__file__',str(m.OPERATOR)))
            stack.enter_context(patch.object(Path,'lstat',return_value=SimpleNamespace(
                st_mode=stat.S_IFREG|0o500,st_uid=0,st_gid=0,st_nlink=1)))
            seen=[]
            stack.enter_context(patch.object(Path,'exists',side_effect=lambda:False))
            stack.enter_context(patch.object(Path,'is_symlink',return_value=False))
            for name in ('d29_previous_quiesced_rollback','d29_inputs','d29_sources','d29_records','d29_live'):
                stack.enter_context(patch.object(m,name,side_effect=lambda *a,**k:seen.append(m.D29_CUSTODY)))
            recover=stack.enter_context(patch.object(m,'d29_recover'))
            m.d29_main(['--preflight-docker29-resume'])
            self.assertEqual(seen[0],original)
            self.assertTrue(all(p==m.D29_RESUME_CUSTODY for p in seen[1:]))
            self.assertEqual(m.D29_CUSTODY,original)
            recover.assert_not_called()

    def test_actual_exclusive_archive_and_restore_preserve_bytes_and_deny_collision(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);route=root/'route';route.mkdir();custody=root/'custody';custody.mkdir()
            pending=route/'slot-retirement.json';pending.write_bytes(b'original-pending')
            with patch.object(m,'ROUTE',route/'transaction.json'),patch.object(m,'D29_PENDING',pending), \
                    patch.object(m,'D29_CUSTODY',custody), \
                    patch.object(m,'D29_PENDING_SHA',hashlib.sha256(b'original-pending').hexdigest()), \
                    patch.object(m,'checked_read',side_effect=lambda p,**kw:p.read_bytes()):
                m.d29_move_pending()
                archive=custody/'original-retirement.uid991.json'
                self.assertFalse(pending.exists());self.assertEqual(archive.read_bytes(),b'original-pending')
                pending.write_bytes(b'foreign-current')
                with self.assertRaises(ValueError):m.d29_move_pending(restore=True)
                self.assertEqual(pending.read_bytes(),b'foreign-current')
                pending.unlink();m.d29_move_pending(restore=True)
                self.assertEqual(pending.read_bytes(),b'original-pending');self.assertFalse(archive.exists())
                archive.write_bytes(b'foreign-archive')
                with self.assertRaises(ValueError):m.d29_move_pending()
                self.assertEqual(archive.read_bytes(),b'foreign-archive')
                self.assertEqual(pending.read_bytes(),b'original-pending')

    def transaction(self, *, fail_admission=False, fail_restore=False, sync_after_move=False, fail_diagnostic=False, spent_run=47496526299):
        events=[];states={};files={};archived=False;sync_count=0
        rows=((Path('/etc/test-one'),b'old-one',b'new-one',0o640,990),
              (Path('/etc/test-two'),b'old-two',b'new-two',0o640,991))
        def control(*args):events.append(('control',)+args);states[args[1] if len(args)>1 else 'reload']=args[0]=='start'
        def replace(path,data,**kw):files[path]=data;events.append(('replace',data))
        def read(path,**kw):return b'replay' if path==m.REPLAY else files[path]
        def sha(raw):return m.D29_REPLAY_SHA if raw==b'replay' else hashlib.sha256(raw).hexdigest()
        def move(*,restore=False):
            nonlocal archived
            events.append(('move',restore))
            if restore and fail_restore:raise OSError('restore denied')
            archived=not restore
            if sync_after_move and not restore:raise OSError('rename succeeded; directory fsync failed')
        def exists(path):return archived and path==m.D29_CUSTODY/'original-retirement.uid991.json'
        def snapshot(path,data,**kw):
            if fail_diagnostic and path.name=='FAILURE.json':raise OSError('diagnostic storage failure')
            events.append(('write',path.name));files[path]=data
        def admit():
            events.append(('admission',))
            if fail_admission:raise ValueError('new source denied')
        with ExitStack() as stack:
            patches={'parent_trusted':lambda p:None,'write_exclusive':snapshot,'d29_sync':lambda:events.append(('sync',)),
                     'd29_records':lambda:b'pending','d29_live':lambda:events.append(('live',)),
                     'systemctl':control,'active':lambda u:states.get(u,False),'atomic_replace':replace,
                     'd29_move_pending':move,'d29_selected_admission':admit,'verify_service_selection':lambda p:events.append(('source',p)),
                     'checked_read':read,'sha':sha}
            for name,fn in patches.items():stack.enter_context(patch.object(m,name,side_effect=fn))
            stack.enter_context(patch.object(m,'d29_failed_reset_plan',return_value=(m.EXECUTOR,m.SOCKET,m.D29_LOOPBACK)))
            stack.enter_context(patch.object(m.os,'mkdir',side_effect=lambda *a:events.append(('mkdir',))))
            stack.enter_context(patch.object(Path,'exists',exists));stack.enter_context(patch.object(Path,'is_symlink',return_value=False))
            try:m.d29_recover(rows,b'pending',spent_run=spent_run)
            except BaseException as e:return events,states,files,e
        return events,states,files,None

    def test_recovery_snapshots_are_durable_before_stops_and_admission_precedes_start(self):
        events,states,files,error=self.transaction()
        self.assertIsNone(error)
        first_stop=events.index(('control','stop',m.BROKER))
        self.assertLess(events.index(('sync',)),first_stop)
        self.assertLess(events.index(('admission',)),events.index(('control','start',m.D29_LOOPBACK)))
        self.assertIn(('write','RECOVERED_NOT_TASK014_ACCEPTANCE'),events)
        self.assertEqual(files[Path('/etc/test-one')],b'new-one')
        self.assertNotIn(('move',True),events)

    def test_new_admission_failure_restores_original_pending_and_quiesces_old_source(self):
        events,states,files,error=self.transaction(fail_admission=True)
        self.assertIsInstance(error,ValueError)
        self.assertIn(('move',True),events)
        self.assertEqual(files[Path('/etc/test-one')],b'old-one')
        self.assertFalse(any(states.values()))
        self.assertIn(('write','ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING'),events)
        self.assertNotIn(('write','RECOVERED_NOT_TASK014_ACCEPTANCE'),events)
        failure=json.loads(files[m.D29_CUSTODY/'FAILURE.json'])
        self.assertEqual(failure,{'phase':'selected_uid991_admission','category':'ValueError'})

    def test_rename_followed_by_fsync_error_still_restores_the_archived_pending(self):
        events,states,files,error=self.transaction(sync_after_move=True)
        self.assertIsInstance(error,OSError)
        self.assertIn(('move',True),events)
        self.assertIn(('write','ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING'),events)

    def test_diagnostic_failure_never_prevents_quiesced_rollback(self):
        events,states,files,error=self.transaction(fail_admission=True,fail_diagnostic=True)
        self.assertIsInstance(error,ValueError)
        self.assertFalse(any(states.values()))
        self.assertEqual(files[Path('/etc/test-one')],b'old-one')
        self.assertIn(('move',True),events)
        self.assertIn(('write','ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING'),events)

    def test_incomplete_pending_restore_never_claims_rollback_success(self):
        events,states,files,error=self.transaction(fail_admission=True,fail_restore=True)
        self.assertRegex(str(error),'M05_D29_ROLLBACK_UNVERIFIED_HOLD')
        self.assertIn(('write','ROLLBACK_UNVERIFIED_HOLD'),events)
        self.assertNotIn(('write','ROLLBACK_QUIESCED_WITH_ORIGINAL_PENDING'),events)

    def test_each_root_admission_failure_stops_before_any_recovery_mutation(self):
        for failing in ('d29_inputs','d29_sources','d29_records','d29_services','d29_live'):
            with self.subTest(failing=failing),ExitStack() as stack:
                stack.enter_context(patch('socket.gethostname',return_value='omnilyzerdev'))
                for fn in ('getuid','geteuid','getgid','getegid'):
                    stack.enter_context(patch.object(m.os,fn,return_value=0))
                stack.enter_context(patch.object(m,'__file__',str(m.OPERATOR)))
                stack.enter_context(patch.object(Path,'lstat',return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG|0o500,st_uid=0,st_gid=0,st_nlink=1)))
                stack.enter_context(patch.object(Path,'exists',return_value=False))
                stack.enter_context(patch.object(Path,'is_symlink',return_value=False))
                for name in ('d29_inputs','d29_sources','d29_records','d29_services','d29_live'):
                    stack.enter_context(patch.object(m,name,side_effect=ValueError('gate denied')
                                                    if name==failing else None))
                recover=stack.enter_context(patch.object(m,'d29_recover'))
                with self.assertRaisesRegex(ValueError,'gate denied'):m.d29_main(['--recover-docker29'])
                recover.assert_not_called()

    def test_nonroot_new_actions_are_denied_before_any_mutation(self):
        with patch.object(m.os,'getuid',return_value=1005),patch.object(m.os,'mkdir') as mkdir:
            for action in ('--preflight-docker29','--recover-docker29'):
                with self.assertRaises(PermissionError):m.main([action])
            mkdir.assert_not_called()


class ReviewedCompletionFixTests(unittest.TestCase):
    """One bounded source switch from the ACTUAL recovered cd3f baseline."""

    def test_exact_recovered_controller_boundary_and_idle_executor(self):
        expected={m.BROKER:('active','running'),m.SOCKET:('active','listening'),
                  m.EXECUTOR:('inactive','dead'),m.D29_LOOPBACK:('active','running')}
        states={u:{'LoadState':'loaded','ActiveState':a,'SubState':b,'Result':'success'}
                for u,(a,b) in expected.items()}
        with patch.object(m,'d29_unit_state',side_effect=lambda u:states[u]), \
             patch.object(m,'verify_service_selection') as source, \
             patch.object(m,'d29_records') as records,patch.object(m,'d29_live'):
            m.rf_boundary(m.D29_ROOT)
            source.assert_called_once_with(str(m.D29_ROOT))
            records.assert_called_once_with(archived=True)
            for unit in expected:
                old=states[unit];states[unit]={**old,'Result':'exit-code'}
                with self.subTest(unit=unit),self.assertRaises(ValueError):m.rf_boundary(m.D29_ROOT)
                states[unit]=old

    def test_exact_new_target_inventory_and_runtime_delta(self):
        if not m.RF_REVIEW.is_dir():self.skipTest('Requires exact private DEV correction handoff')
        self.assertEqual(len(m.RF_PLAN),4)
        for name,before,after,mode,gid in m.RF_PLAN:
            old=(m.D29_REVIEW/name.lstrip('/')).read_bytes()
            new=(m.RF_REVIEW/name.lstrip('/')).read_bytes()
            self.assertEqual(hashlib.sha256(old).hexdigest(),before)
            self.assertEqual(hashlib.sha256(new).hexdigest(),after)
            if name.endswith('.json'):
                a,b=json.loads(old),json.loads(new)
                self.assertEqual({k for k in a if a[k]!=b[k]}, {'source_sha256','reviewed_installed_commit'})
                self.assertEqual({k for k in a['source_sha256'] if a['source_sha256'][k]!=b['source_sha256'][k]},
                                 {'deployment/analytics_executor.py','deployment/analytics_route_journal.py'})
                self.assertEqual(a['expected_workflow_sha'],b['expected_workflow_sha'])
            else:self.assertEqual(new,old.replace(str(m.D29_ROOT).encode(),str(m.RF_ROOT).encode()))

    def test_new_cli_denies_nonroot_and_used_custody_before_source_or_controls(self):
        with patch.object(m.os,'getuid',return_value=1005),patch.object(m,'rf_sources') as sources:
            with self.assertRaises(PermissionError):m.rf_main(['--switch-review-fix'])
            sources.assert_not_called()
        with tempfile.TemporaryDirectory() as temp,ExitStack() as stack:
            for fn in ('getuid','geteuid','getgid','getegid'):stack.enter_context(patch.object(m.os,fn,return_value=0))
            stack.enter_context(patch.object(m,'__file__',str(m.OPERATOR)))
            stack.enter_context(patch.object(m,'parent_trusted'))
            stack.enter_context(patch.object(m,'checked_read',return_value=b'operator'))
            stack.enter_context(patch.object(m,'RF_CUSTODY',Path(temp)))
            stack.enter_context(patch('socket.gethostname',return_value='omnilyzerdev'))
            mutation=stack.enter_context(patch.object(m,'rf_switch'))
            with self.assertRaisesRegex(ValueError,'one-use'):m.rf_main(['--switch-review-fix'])
            mutation.assert_not_called()

    def transaction(self,*,failure=None,diagnostic_failure=False):
        events=[];files={};states={m.BROKER:True,m.SOCKET:True,m.EXECUTOR:False,m.D29_LOOPBACK:True}
        rows=((Path('/etc/test-one'),b'old-one',b'new-one',0o640,990),
              (Path('/etc/test-two'),b'old-two',b'new-two',0o640,991))
        def control(*args):
            events.append(('control',)+args)
            if len(args)>1:states[args[1]]=args[0]=='start'
        def replace(path,data,**kwargs):
            if failure=='rollback' and data==b'old-one':raise OSError('injected restore failure')
            files[path]=data;events.append(('replace',data))
        def write(path,data,**kwargs):
            if diagnostic_failure and path.name=='FAILURE.json':raise OSError('diagnostic disk failure')
            files[path]=data;events.append(('write',path.name))
        def admit(**kwargs):
            events.append(('admit',kwargs.get('source_sha',m.D29_SHA)))
            if kwargs and failure in ('admission','rollback'):raise ValueError('injected new admission')
        def boundary(root):
            events.append(('boundary',root))
            self.assertTrue(states[m.BROKER] and states[m.SOCKET] and states[m.D29_LOOPBACK])
            self.assertFalse(states[m.EXECUTOR])
            if root==m.RF_ROOT and failure=='boundary':raise ValueError('injected final boundary')
        patches={'parent_trusted':lambda p:None,'write_exclusive':write,'rf_sync':lambda:events.append(('sync',)),
                 'systemctl':control,'active':lambda u:states[u],'atomic_replace':replace,
                 'd29_records':lambda **kw:events.append(('records',kw)), 'd29_live':lambda:None,
                 'd29_selected_admission':admit,'rf_boundary':boundary,'checked_read':lambda p,**kw:files[p]}
        with ExitStack() as stack:
            for name,fn in patches.items():stack.enter_context(patch.object(m,name,side_effect=fn))
            stack.enter_context(patch.object(m.os,'mkdir',side_effect=lambda *a:events.append(('mkdir',))))
            try:m.rf_switch(rows)
            except BaseException as error:return events,files,states,error
        return events,files,states,None

    def test_switch_snapshots_durable_before_stop_and_uid991_before_start(self):
        events,files,states,error=self.transaction();self.assertIsNone(error)
        self.assertLess(events.index(('sync',)),events.index(('control','stop',m.BROKER)))
        self.assertLess(events.index(('admit',m.RF_SHA)),events.index(('control','start',m.SOCKET)))
        self.assertIn(('write','SOURCE_SWITCH_COMPLETE'),events)
        self.assertNotIn(('control','stop',m.D29_LOOPBACK),events)
        self.assertEqual(files[Path('/etc/test-one')],b'new-one')

    def test_admission_or_final_boundary_failure_restores_healthy_cd3f(self):
        for failure in ('admission','boundary'):
            with self.subTest(failure=failure):
                events,files,states,error=self.transaction(failure=failure)
                self.assertIsInstance(error,ValueError)
                self.assertEqual(files[Path('/etc/test-one')],b'old-one')
                self.assertIn(('boundary',m.D29_ROOT),events)
                self.assertIn(('write','ROLLBACK_TO_RECOVERED_CD3F'),events)
                self.assertNotIn(('write','SOURCE_SWITCH_COMPLETE'),events)
                self.assertIn('phase',json.loads(files[m.RF_CUSTODY/'FAILURE.json']))

    def test_diagnostic_failure_does_not_prevent_healthy_rollback(self):
        events,files,states,error=self.transaction(failure='admission',diagnostic_failure=True)
        self.assertIsInstance(error,ValueError)
        self.assertIn(('write','ROLLBACK_TO_RECOVERED_CD3F'),events)

    def test_unverified_rollback_quiesces_controllers_and_retains_loopback(self):
        events,files,states,error=self.transaction(failure='rollback')
        self.assertRegex(str(error),'ROLLBACK_UNVERIFIED_HOLD')
        self.assertFalse(any(states[u] for u in (m.BROKER,m.SOCKET,m.EXECUTOR)))
        self.assertTrue(states[m.D29_LOOPBACK])
        self.assertIn(('write','ROLLBACK_UNVERIFIED_HOLD'),events)
        self.assertNotIn(('write','ROLLBACK_TO_RECOVERED_CD3F'),events)





class CandidateRootRecoveryTests(unittest.TestCase):
    """Rebind the SAME retirement engine to the exact new spent incident."""

    def test_exact_slot_empty_config_delta(self):
        if not m.CR_REVIEW.is_dir():self.skipTest('Requires exact private DEV candidate-root handoff')
        for name,before,after,mode,gid in m.CR_PLAN:
            old=(m.RF_REVIEW/name.lstrip('/')).read_bytes()
            new=(m.CR_REVIEW/name.lstrip('/')).read_bytes()
            self.assertEqual(hashlib.sha256(old).hexdigest(),before)
            self.assertEqual(hashlib.sha256(new).hexdigest(),after)
            if name.endswith('.json'):
                a,b=json.loads(old),json.loads(new)
                self.assertEqual({k for k in a['source_sha256'] if a['source_sha256'][k]!=b['source_sha256'][k]},
                                 {'deployment/analytics_first_install.py'})
                self.assertEqual(a['expected_workflow_sha'],b['expected_workflow_sha'])
            else:self.assertEqual(new,old.replace(str(m.RF_ROOT).encode(),str(m.CR_ROOT).encode()))

    def invoke(self,action,*,fail=False):
        names=('SOURCE','D29_SHA','D29_ROOT','D29_CUSTODY','D29_PENDING_SHA',
               'D29_REPLAY_SHA','D29_REQUEST','d29_records','d29_live','d29_selected_admission')
        before={n:getattr(m,n) for n in names};seen=[]
        def records(**kwargs):
            self.assertEqual(kwargs,{'retirement_phase':'slot_empty','spent_run':47508092399})
            self.assertEqual(m.D29_REQUEST,m.CR_REQUEST)
            self.assertEqual(m.D29_REPLAY_SHA,m.CR_REPLAY_SHA)
            self.assertEqual(m.D29_PENDING_SHA,m.CR_PENDING_SHA)
            return b'original-new-spent-pending'
        def recover(rows,pending,**kwargs):
            self.assertEqual(kwargs,{'spent_run':47508092399})
            self.assertEqual(m.D29_CUSTODY,m.CR_CUSTODY)
            self.assertEqual(m.SOURCE,m.RF_ROOT)
            self.assertEqual(m.D29_ROOT,m.CR_ROOT)
            self.assertEqual(pending,b'original-new-spent-pending');seen.append('recover')
            if fail:raise OSError('injected recovery failure')
        with ExitStack() as stack:
            for n in ('getuid','geteuid','getgid','getegid'):stack.enter_context(patch.object(m.os,n,return_value=0))
            stack.enter_context(patch('socket.gethostname',return_value='omnilyzerdev'))
            stack.enter_context(patch.object(m,'__file__',str(m.OPERATOR)))
            stack.enter_context(patch.object(m,'parent_trusted'))
            stack.enter_context(patch.object(m,'checked_read',return_value=b'rootoperator'))
            for n in ('cr_prior_custody','cr_sources','cr_boundary','cr_live'):
                stack.enter_context(patch.object(m,n))
            stack.enter_context(patch.object(m,'cr_inputs',return_value=()))
            original_records=stack.enter_context(patch.object(m,'d29_records',side_effect=records))
            stack.enter_context(patch.object(m,'d29_recover',side_effect=recover))
            try:
                if fail:
                    with self.assertRaises(OSError):m.cr_main([action])
                else:m.cr_main([action])
                self.assertIs(m.d29_records,original_records)
                for n in names:
                    if n!='d29_records':self.assertIs(getattr(m,n),before[n])
            finally:
                for n in names:
                    if n!='d29_records':self.assertIs(getattr(m,n),before[n])
        self.assertEqual(seen,[] if action=='--preflight-candidate-root-fix' else ['recover'])

    def test_preflight_new_incident_binding_restored_without_recovery(self):
        self.invoke('--preflight-candidate-root-fix')

    def test_recovery_uses_new_incident_and_restores_global_bindings(self):
        self.invoke('--recover-candidate-root-fix')

    def test_failed_recovery_still_restores_global_bindings(self):
        self.invoke('--recover-candidate-root-fix',fail=True)

    def test_readonly_boundary_requires_actual_failed_executor_and_pending_loopback(self):
        states={m.BROKER:('active','running','success'),m.SOCKET:('active','listening','success'),
                m.EXECUTOR:('failed','failed','exit-code'),m.D29_LOOPBACK:('activating','auto-restart','exit-code')}
        def state(unit):
            a,b,c=states[unit];return dict(LoadState='loaded',ActiveState=a,SubState=b,Result=c)
        with patch.object(m,'d29_unit_state',side_effect=state),patch.object(m,'verify_service_selection'):
            m.cr_boundary()
            states[m.EXECUTOR]=('inactive','dead','success')
            with self.assertRaises(ValueError):m.cr_boundary()

    def test_engine_manifest_binds_new_spent_run(self):
        fixture=Docker29RecoveryTests()
        events,states,files,error=fixture.transaction(spent_run=47508092399)
        self.assertIsNone(error)
        self.assertEqual(json.loads(files[m.D29_CUSTODY/'manifest.json'])['spent_run'],47508092399)


if __name__=="__main__":
    unittest.main()
