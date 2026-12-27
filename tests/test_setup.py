import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock


def module(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parents[1] / 'installer' / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


service, profile = module('service'), module('profile')


def command(path='/old/bin/hermes', args='gateway run', tick='1', ignore='no'):
    return f'{{ path={path} ; argv[]={path} {args} ; ignore_errors={ignore} ; start_time={tick} ; pid=13 }}'


class TestSetup(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.config = self.root / 'config.yaml'
        self.config.write_text('{"plugins":{"enabled":["example"]},"mcp_servers":{"test":{}}}')
        self.plugin = self.root / 'plugins/example/plugin.yaml'
        self.plugin.parent.mkdir(parents=True)
        self.plugin.write_text('name: example')
        (self.root / '.env').write_text('LOCAL_TEST=yes')

    def test_copy_is_exact_and_private(self):
        initial = profile.fingerprint(self.root)['hash']
        snapshot = profile.fingerprint(self.root, backup=True)
        backup = self.root / snapshot['backup']
        self.assertEqual(snapshot['hash'], initial)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.plugin.read_bytes(), (backup / 'plugins/example/plugin.yaml').read_bytes())
        self.assertEqual(profile.fingerprint(self.root)['hash'], initial)
        self.plugin.write_text('changed')
        self.assertNotEqual(profile.fingerprint(self.root)['hash'], initial)

    def test_symlink_refused(self):
        self.plugin.unlink()
        self.plugin.symlink_to(self.config)
        with self.assertRaises(ValueError):
            profile.fingerprint(self.root)

    def test_active_turn(self):
        record = dict(kind='hermes-gateway', hermes_home=str(self.root), pid=10,
                      gateway_state='running', platforms={'telegram': {'state': 'connected'}},
                      active_agents=0, restart_requested=False)
        path = self.root / 'gateway_state.json'
        path.write_text(json.dumps(record))
        self.assertFalse(profile.state(self.root)['busy'])
        path.write_text(json.dumps(dict(record, active_work=['turn'])))
        self.assertTrue(profile.state(self.root)['busy'])

    def test_supported_commands(self):
        self.assertEqual(service.launch_args(command()), 'gateway run')
        self.assertEqual(service.launch_args(command('/v/bin/python3', '-m hermes_cli.main -p one gateway run')),
                         '-p one gateway run')
        for arg in ('other run', 'gateway run --unknown', '--profile $HOME gateway run'):
            with self.assertRaises(service.CheckError):
                service.launch_args(command(args=arg))

    def test_old_unit_identity_ignores_only_process_changes(self):
        signature = lambda cmd: service.definition({'ExecStart': cmd})
        self.assertEqual(signature(command()), signature(command(tick='2')))
        self.assertNotEqual(signature(command()), signature(command('/other/bin/hermes')))
        with self.assertRaises(service.CheckError):
            signature(command() + command())

    def test_stop_hooks(self):
        props = {'ExecStop': command(args='--run-module gateway.systemd_stop_mark', ignore='yes')}
        text = service.override_text('/new/bin/hermes', 'gateway run', props)
        self.assertIn('ExecStop=-/new/bin/hermes --run-module gateway.systemd_stop_mark', text)
        self.assertNotIn('ExecStopPost=', text)
        with self.assertRaises(service.CheckError):
            service.override_text('/new/bin/hermes', 'gateway run', {'ExecStop': command(args='custom')})

    def test_omitted_empty_fields(self):
        svc = object.__new__(service.Service)
        svc.unit = 'hermes-test.service'
        svc.ctl = lambda *a: 'NeedDaemonReload=no\nExecStart=' + command() + '\n'
        self.assertEqual(svc.show()['EnvironmentFiles'], '')

    def gateway(self):
        svc = object.__new__(service.Service)
        svc.unit, svc.base = 'hermes-test.service', self.root
        svc.original = self.root / 'signature'
        svc.before = dict(ExecStart=command(), ActiveState='active', ExecStop='', MainPID='13')
        svc.signature = service.definition(svc.before)
        svc.idle = Mock()
        svc.profile = Mock(return_value={'hash': 'match'})
        svc.show = Mock(side_effect=[svc.before, dict(ActiveState='inactive', MainPID='0'), svc.before])
        svc.check_policy = Mock()
        svc.state = Mock(return_value={'busy': False})
        svc.confirm = Mock()
        svc.change = Mock()
        svc.ctl = Mock()
        svc.ready = Mock()
        svc.probe = Mock()
        return svc

    @patch.object(service, 'protected')
    def test_candidate_error_recovers(self, unused):
        svc = self.gateway()
        svc.probe.side_effect = service.CheckError('MCP failed')
        steps = []
        with self.assertRaisesRegex(service.CheckError, 'MCP failed'):
            svc.switch(True, 'match', steps.append)
        self.assertEqual(steps[-1], 'restored')
        self.assertEqual([c.args[0] for c in svc.change.call_args_list], ['add', 'remove'])
        self.assertEqual([c.args[0] for c in svc.ready.call_args_list], [True, False])

    @patch.object(service, 'protected')
    def test_late_policy_change_stops_unverified_recovery(self, unused):
        svc = self.gateway()
        svc.probe.side_effect = service.CheckError('MCP failed')
        svc.check_policy.side_effect = [None, None, None, service.CheckError('drift')]
        with self.assertRaisesRegex(service.CheckError, 'drift'):
            svc.switch(True, 'match', lambda _: None)
        self.assertEqual(svc.ctl.call_args.args[0], 'stop')

    @patch.object(service, 'protected')
    def test_rollback_start_timeout_cancels_pending_start(self, unused):
        svc = self.gateway()
        svc.probe.side_effect = service.CheckError('failed probe')
        starts = []
        def timeout_second_start(action, *args, **kw):
            if action == 'start':
                starts.append(action)
                if len(starts) == 2:
                    raise TimeoutError('systemctl client timed out')
        svc.ctl.side_effect = timeout_second_start
        with self.assertRaises(TimeoutError):
            svc.switch(True, 'match', lambda _: None)
        self.assertEqual(svc.ctl.call_args.args[0], 'stop')
        self.assertEqual(svc.confirm.call_args.args[0], False)

    def test_busy_keeps_gateway_untouched(self):
        svc = self.gateway()
        svc.state.return_value['busy'] = True
        with self.assertRaises(service.CheckError):
            svc.switch(True, 'match', lambda _: None)
        svc.ctl.assert_not_called()


if __name__ == '__main__':
    unittest.main()
