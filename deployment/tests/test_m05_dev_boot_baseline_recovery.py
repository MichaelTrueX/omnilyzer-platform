"""File: deployment/tests/test_m05_dev_boot_baseline_recovery.py
Purpose: Failure-boundary tests for the exact DEV boot recovery operator.
Related: ../operators/m05_dev_boot_baseline_recovery.py, Issue #281.
All privileged writes, Docker and systemd actions are mocked. Native Docker
lifecycle qualification lives separately; neither is independent approval.
"""
from __future__ import annotations

from contextlib import ExitStack
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock, patch

PATH = Path(__file__).resolve().parents[1] / 'operators/m05_dev_boot_baseline_recovery.py'
SPEC = importlib.util.spec_from_file_location('m05_boot_recovery', PATH)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class BootRecoveryTests(unittest.TestCase):
    def data(self):
        return {'uid991_image_and_route': {'blue': m.SPECS[m.BLUE][2], 'green': m.SPECS[m.GREEN][2],
                                           'rules': [{'id': 2, 'spec': m.CANARY}]},
                'closed_container_inventory': {'original': True},
                'exact_boot_service_state': {name: {'state': 'before'} for name in
                                             (m.LOOPBACK, m.BROKER, m.EXECUTOR, m.EXECUTOR_SOCKET)}}

    def harness(self, stack):
        data = self.data()
        calls = []
        for name in ('snapshot', 'protected', 'stop_all', 'configure_endpoints',
                     'replace_supervisor', 'start_all', 'marker', 'rollback'):
            stack.enter_context(patch.object(m, name, side_effect=lambda *a, n=name, **kw: calls.append((n, a, kw))))
        stack.enter_context(patch.object(m, 'preflight', return_value=([{'status': 'PASS'}], data)))
        stack.enter_context(patch.object(m, 'inventory', return_value=data['closed_container_inventory']))
        stack.enter_context(patch.object(m, 'units', return_value=data['exact_boot_service_state']))
        stack.enter_context(patch.object(m, 'read', return_value=b'supervisor'))
        stack.enter_context(patch.object(m, 'command', side_effect=lambda a: calls.append(('command', a, {}))))
        return data, calls

    def test_preflight_holds_before_any_snapshot_or_mutation(self):
        with patch.object(m, 'preflight', return_value=([{'status': 'HOLD'}], {})), \
                patch.object(m, 'snapshot') as snapshot, patch.object(m, 'command') as cmd:
            with self.assertRaisesRegex(m.RecoveryHold, 'PREFLIGHT_HOLD'):
                m.recover()
            snapshot.assert_not_called()
            cmd.assert_not_called()

    def test_all_independent_preflight_failures_reported_and_bad_source_not_imported(self):
        with ExitStack() as stack:
            for name in ('protected', 'source', 'inventory', 'db_ready', 'units', 'read'):
                stack.enter_context(patch.object(m, name, side_effect=m.RecoveryHold(name.upper())))
            stack.enter_context(patch.object(m, 'parents'))
            stack.enter_context(patch.object(m, 'docker', return_value=b'{"Version":"29.8.1","ApiVersion":"1.56"}'))
            stack.enter_context(patch.object(m.os.path, 'lexists', return_value=False))
            stack.enter_context(patch.object(m.socket, 'gethostname', return_value='omnilyzerdev'))
            stack.enter_context(patch.object(m.os, 'getuid', return_value=0))
            stack.enter_context(patch.object(m.os, 'geteuid', return_value=0))
            observed = stack.enter_context(patch.object(m, 'guard_observation'))
            checks, _ = m.preflight()
            self.assertEqual(sum(c['status'] == 'HOLD' for c in checks), 7)
            self.assertEqual(checks[-1]['status'], 'BLOCKED')
            observed.assert_not_called()

    def test_snapshot_durability_failure_never_stops_a_service(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'snapshot', side_effect=OSError('fsync failed')))
            with self.assertRaises(OSError):
                m.recover()
            self.assertEqual(calls, [])

    def test_snapshot_and_drift_checks_precede_first_service_stop(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'inventory', side_effect=m.RecoveryHold('DRIFT')))
            with self.assertRaisesRegex(m.RecoveryHold, 'DRIFT'):
                m.recover()
            self.assertEqual([c[0] for c in calls], ['snapshot', 'protected'])

    def test_endpoint_failure_invokes_rollback_and_does_not_start_any_new_source(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'configure_endpoints', side_effect=m.RecoveryHold('connect')))
            with self.assertRaisesRegex(m.RecoveryHold, 'RECOVERY_FAILED_ROLLBACK_VERIFIED'):
                m.recover()
            names = [x[0] for x in calls]
            self.assertEqual(names[:4], ['snapshot', 'protected', 'command', 'stop_all'])
            self.assertEqual(names[-1], 'rollback')
            self.assertNotIn('replace_supervisor', names)
            self.assertNotIn('start_all', names)

    def test_uncertain_command_is_preserved_without_automatic_retry_or_rollback(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'stop_all', side_effect=subprocess.TimeoutExpired('stop', 35)))
            with self.assertRaises(subprocess.TimeoutExpired):
                m.recover()
            self.assertNotIn('rollback', [x[0] for x in calls])
            self.assertEqual(calls[-1][1][0], 'AMBIGUOUS_COMMAND_HOLD.json')

    def test_failed_rollback_writes_only_unverified_marker(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'stop_all', side_effect=m.RecoveryHold('stop')))
            stack.enter_context(patch.object(m, 'rollback', side_effect=m.RecoveryHold('restore failed')))
            with self.assertRaisesRegex(m.RecoveryHold, 'ROLLBACK_UNVERIFIED_HOLD'):
                m.recover()
            self.assertEqual(calls[-1][1][0], 'ROLLBACK_UNVERIFIED_HOLD.json')
            self.assertFalse(any('ROLLBACK_VERIFIED.json' in x[1] for x in calls))

    def test_partial_endpoint_rollback_does_not_require_running_app_health(self):
        data = self.data()
        with ExitStack() as stack:
            for name in ('command', 'stop_all', 'configure_endpoints', 'start_all',
                         'protected', 'wait', 'marker'):
                stack.enter_context(patch.object(m, name))
            read = stack.enter_context(patch.object(m, 'read', return_value=b'old'))
            stack.enter_context(patch.object(m, 'digest', return_value=m.OLD_SUPERVISOR))
            observed = stack.enter_context(patch.object(m, 'guard_observation', side_effect=[
                {'rules': data['uid991_image_and_route']['rules']}, data['uid991_image_and_route']]))
            inventory = stack.enter_context(patch.object(m, 'inventory'))
            m.rollback(data)
            self.assertEqual(observed.call_args_list[0].args, ('rules',))
            inventory.assert_called_once_with()
            self.assertTrue(read.called)

    def test_unknown_route_during_rollback_is_preserved(self):
        data = self.data()
        with patch.object(m, 'command'), patch.object(m, 'guard_observation', return_value={
            'rules': [{'id': 2, 'spec': m.CANARY}, {'id': 9, 'spec': m.TARGET}]}), \
                patch.object(m, 'stop_all') as stop:
            with self.assertRaisesRegex(m.RecoveryHold, 'UNOWNED_ROUTE_PRESERVED'):
                m.rollback(data)
            stop.assert_not_called()

    def test_only_confirmed_owned_green_route_removed_on_rollback(self):
        data = self.data()
        owned = {'id': 9, 'spec': m.TARGET}
        data['created_rule'] = owned
        with patch.object(m, 'command'), patch.object(m, 'guard_observation', side_effect=[
            {'rules': [{'id': 2, 'spec': m.CANARY}, owned]}, {}]) as observed, \
                patch.object(m, 'stop_all', side_effect=m.RecoveryHold('stop here')):
            with self.assertRaisesRegex(m.RecoveryHold, 'stop here'):
                m.rollback(data)
            self.assertEqual(observed.call_args_list[1].args, ('remove_green', owned))

    def test_unclean_postgres_stop_prevents_endpoint_edits(self):
        states = {cid: {'running': False, 'oom': False, 'exit_code': 137 if cid == m.PG else 0}
                  for cid in m.SPECS}
        with patch.object(m, 'container', side_effect=lambda cid: states[cid]), \
                patch.object(m, 'docker') as docker:
            with self.assertRaisesRegex(m.RecoveryHold, 'DATABASE_SHUTDOWN_UNCLEAN'):
                m.stop_all()
            docker.assert_not_called()

    def test_running_container_or_foreign_network_rejected_before_disconnect(self):
        with patch.object(m, 'network'), patch.object(m, 'container', return_value={'running': True}), \
                patch.object(m, 'docker') as docker:
            with self.assertRaisesRegex(m.RecoveryHold, 'NETWORK_CHANGE_REQUIRES_STOP'):
                m.configure_endpoints(True)
            docker.assert_not_called()

    def test_dynamic_reconnect_explicitly_restores_json_null_and_exact_aliases(self):
        response = Mock(status=200)
        response.read.return_value = b''
        connection = Mock()
        connection.getresponse.return_value = response
        with patch.object(m.http.client, 'HTTPConnection', return_value=connection), \
                patch.object(m.socket, 'socket'):
            m.dynamic_connect(m.BLUE)
        call = connection.request.call_args
        self.assertEqual(call.args[:2], ('POST', '/v1.56/networks/' + m.NETWORK_ID + '/connect'))
        self.assertEqual(json.loads(call.args[2]), {'Container': m.BLUE,
                         'EndpointConfig': {'Aliases': m.SPECS[m.BLUE][4], 'IPAMConfig': None}})
        connection.close.assert_called_once()

    def test_foreign_container_cannot_reach_docker_or_dynamic_connect(self):
        with patch.object(m, 'docker') as docker, patch.object(m.http.client, 'HTTPConnection') as http:
            for operation in (m.container, m.dynamic_connect):
                with self.assertRaisesRegex(m.RecoveryHold, 'FOREIGN_CONTAINER'):
                    operation('f' * 64)
            docker.assert_not_called()
            http.assert_not_called()

    def test_no_caller_path_or_nonroot_can_execute_recovery(self):
        with patch.object(m.socket, 'gethostname', return_value='omnilyzerdev'), \
                patch.object(m.os, 'getuid', return_value=0), \
                patch.object(m.os, 'geteuid', return_value=0), patch.object(m, 'recover') as recover:
            with self.assertRaisesRegex(m.RecoveryHold, 'ROOT_OPERATOR_INSTALL_REQUIRED'):
                m.main(['--recover'])
            recover.assert_not_called()
        with patch.object(m.os, 'getuid', return_value=1005):
            with self.assertRaisesRegex(m.RecoveryHold, 'DEV_ROOT_REQUIRED'):
                m.main(['--preflight'])

    def test_interrupt_preserves_ambiguous_state_instead_of_starting_rollback(self):
        with ExitStack() as stack:
            _, calls = self.harness(stack)
            stack.enter_context(patch.object(m, 'stop_all', side_effect=KeyboardInterrupt))
            with self.assertRaises(KeyboardInterrupt):
                m.recover()
            self.assertNotIn('rollback', [x[0] for x in calls])
            self.assertEqual(calls[-1][1][0], 'AMBIGUOUS_COMMAND_HOLD.json')

    def test_before_image_custody_syncs_directory_and_parent_last(self):
        calls = []
        with patch.object(m, 'parents'), patch.object(m.os, 'mkdir'), \
                patch.object(m, 'read', return_value=b'source'), \
                patch.object(m, 'digest', side_effect=[m.OLD_SUPERVISOR, m.NEW_SUPERVISOR]), \
                patch.object(m, 'write_new', side_effect=lambda path, raw: calls.append(('write', path))), \
                patch.object(m, 'sync', side_effect=lambda path: calls.append(('sync', path))):
            m.snapshot(self.data())
        self.assertEqual([x[0] for x in calls], ['write', 'write', 'write', 'sync', 'sync'])
        self.assertEqual(calls[-2:], [('sync', m.CUSTODY), ('sync', m.CUSTODY.parent)])

    def test_payload_swap_after_preflight_is_denied_before_creating_custody(self):
        with patch.object(m, 'parents'), patch.object(m, 'read', side_effect=[b'old', b'swapped']), \
                patch.object(m, 'digest', side_effect=[m.OLD_SUPERVISOR, 'foreign']), \
                patch.object(m.os, 'mkdir') as mkdir, patch.object(m, 'write_new') as write:
            with self.assertRaisesRegex(m.RecoveryHold, 'SUPERVISOR_BYTES_CHANGED_BEFORE_CUSTODY'):
                m.snapshot(self.data())
            mkdir.assert_not_called()
            write.assert_not_called()

    def test_supervisor_replace_requires_expected_preimage_before_any_write(self):
        with patch.object(m, 'parents'), patch.object(m, 'read', return_value=b'foreign'), \
                patch.object(m, 'write_new') as write, patch.object(m.os, 'replace') as replace:
            with self.assertRaisesRegex(m.RecoveryHold, 'SUPERVISOR_CHANGED_BEFORE_REPLACE'):
                m.replace_supervisor(b'new', m.OLD_SUPERVISOR, '.m05-next')
            write.assert_not_called()
            replace.assert_not_called()

    def test_changed_canary_id_is_not_removed_during_rollback(self):
        data = self.data()
        data['created_rule'] = {'id': 9, 'spec': m.TARGET}
        with patch.object(m, 'command'), patch.object(m, 'guard_observation', return_value={
            'rules': [{'id': 88, 'spec': m.CANARY}, data['created_rule']]}), \
                patch.object(m, 'stop_all') as stop:
            with self.assertRaisesRegex(m.RecoveryHold, 'FOREIGN_ROLLBACK_ROUTE'):
                m.rollback(data)
            stop.assert_not_called()

    def test_success_starts_only_supervisor_and_does_not_claim_task014_acceptance(self):
        with ExitStack() as stack:
            data, calls = self.harness(stack)
            active = {**data['exact_boot_service_state'], m.LOOPBACK: {
                'ActiveState': 'active', 'SubState': 'running'}}
            stack.enter_context(patch.object(m, 'units', side_effect=[data['exact_boot_service_state'], active, active]))
            added = {**data['uid991_image_and_route'], 'rules': [
                *data['uid991_image_and_route']['rules'], {'id': 9, 'spec': m.TARGET}]}
            stack.enter_context(patch.object(m, 'guard_observation', side_effect=lambda action='observe':
                                            data['uid991_image_and_route'] if action == 'observe' else added))
            stack.enter_context(patch.object(m.time, 'sleep'))
            m.recover()
            services = [c[1] for c in calls if c[0] == 'command']
            self.assertEqual(services, [('/usr/bin/systemctl', 'stop', m.LOOPBACK),
                                        ('/usr/bin/systemctl', 'start', m.LOOPBACK)])
            marker = calls[-1]
            self.assertEqual(marker[1], ('BASELINE_RECOVERED.json',))
            self.assertIs(marker[2]['task014_acceptance'], False)
            self.assertNotIn('rollback', [c[0] for c in calls])


if __name__ == '__main__':
    unittest.main()
