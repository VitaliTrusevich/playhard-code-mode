"""Detached supervisor. Runs only the fixed build and gateway transaction."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
PY = ['/usr/bin/python3', '-I', '-B']
ENV = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
JOB = 'zz-playhard-code-mode.conf'
# sha256 of the sorted (filename, NUL, binary file digest) entries in v0.4.0.
# Only the previous public managed plugin is eligible for unattended updates.
PREVIOUS_PLUGIN = '0cfd716dd1097a51dbf011fcf2bee6195ae7e704f731da67604b3af60e7fd750'


class CheckError(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise CheckError(reason)


def run(argv, *, timeout=40, env=ENV, **kwargs):
    return subprocess.run(argv, env=env, capture_output=True, text=True, check=True,
                          timeout=timeout, **kwargs).stdout


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def plugin_digest(folder):
    result = hashlib.sha256()
    for item in sorted(folder.iterdir()):
        require(stat.S_ISREG(item.lstat().st_mode), 'unexpected plugin entry')
        result.update(item.name.encode() + b'\0' + bytes.fromhex(digest(item)))
    return result.hexdigest()


def protected(path):
    for item in (path, *path.parents):
        info = item.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                'unprotected install directory')


def build(parent, uid, group):
    # Only a private output directory is writable outside the temporary namespace.
    # Its enclosing 0700 directory stays inaccessible to the service during hand-off.
    require(shutil.disk_usage(parent).free > 4 * 1024**3, 'need 4 GiB of free space in /opt')
    work = parent / 'out'
    work.mkdir()
    os.chown(work, uid, group)
    args = ['/usr/bin/bwrap', '--die-with-parent', '--unshare-pid', '--unshare-ipc',
            '--unshare-uts', '--new-session', '--clearenv', '--chmod', '0755', '/',
            '--perms', '0755', '--dir', '/etc', '--dev', '/dev', '--proc', '/proc', '--perms', '01777', '--tmpfs', '/tmp']
    for path in ('/usr', '/bin', '/lib', '/lib64', '/etc/ssl', '/etc/hosts', '/etc/resolv.conf',
                 '/etc/nsswitch.conf', '/etc/passwd', '/etc/group'):
        if Path(path).exists():
            args += ['--ro-bind', path, path]
    args += ['--ro-bind', str(HERE), '/src', '--bind', str(work), '/out', '--chdir', '/out',
             '--setenv', 'HOME', '/out', '--setenv', 'PATH', '/out:/usr/bin:/bin',
             '--setenv', 'LANG', 'C.UTF-8', '--setenv', 'UV_LINK_MODE', 'copy',
             '/usr/bin/setpriv', '--reuid', str(uid), '--regid', str(group), '--clear-groups',
             '--no-new-privs', '/bin/bash', '-ec',
             '/usr/bin/python3 -I -B /src/fetch_uv.py && /bin/bash /src/build-payload.sh /out/build']
    run(args, timeout=1200)
    # Never follow links from the builder. The service user cannot reach this tree.
    result = work / 'build'
    require(all(stat.S_ISDIR(p.lstat().st_mode) for p in (work, result, result / 'payload'))
            and stat.S_ISREG((result / 'integrity.json').lstat().st_mode), 'invalid build result')
    work.chmod(0o755)
    run(['/usr/bin/chown', '-hR', '0:0', '--', str(work)], timeout=240)
    protected(result)
    return result


def launch_args(start):
    match = re.fullmatch(r'\{ path=([^ ;]+) ; argv\[\]=([^;]+) ; ignore_errors=no ; .*\}', start)
    require(match and start.count('{ path=') == 1, 'unsupported service command')
    argv = match[2].split()
    require(argv and argv[0] == match[1] and argv[0].startswith('/'), 'non-standard launcher')
    if Path(argv[0]).name == 'hermes':
        tail = argv[1:]
    else:
        require(re.fullmatch(r'python(?:3(?:\.\d+)?)?', Path(argv[0]).name)
                and argv[1:3] == ['-m', 'hermes_cli.main'], 'unsupported Hermes wrapper')
        tail = argv[3:]
    require(re.fullmatch(r'(?:(?:-p|--profile) [A-Za-z0-9._-]+ )?gateway run(?: --replace)?',
                         ' '.join(tail)), 'unsupported gateway flags')
    return ' '.join(tail)


HOOKS = {'ExecStop': 'gateway.systemd_stop_mark', 'ExecStopPost': 'gateway.cgroup_cleanup'}


def definition(props):
    # systemd appends per-run timing and pid information after ignore_errors.
    material = {key: props.get(key, '') for key in
                ('FragmentPath', 'DropInPaths', 'User', 'WorkingDirectory', 'EnvironmentFiles')}
    for key in ('ExecStart', *HOOKS):
        value = props.get(key, '')
        require(not value or (value.count('{ path=') == 1 and ' ; ignore_errors=' in value),
                'multiple or unsupported systemd commands')
        material[key] = value.partition(' ; start_time=')[0]
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def override_text(exe, args, props):
    contents = f'[Service]\nExecStart=\nExecStart={exe} {args}\n'
    for key, module in HOOKS.items():
        value = props.get(key, '')
        if not value:
            continue
        require(value.count('{ path=') == 1 and
                (' --run-module ' + module + ' ; ignore_errors=yes ; ' in value
                 or ' -m ' + module + ' ; ignore_errors=yes ; ' in value),
                'nonstandard stop hook, manual review required')
        contents += f'{key}=\n{key}=-{exe} --run-module {module}\n'
    return contents


class Service:
    def __init__(self, home, uid):
        self.home = home
        self.uid = uid
        self.account = pwd.getpwuid(uid)
        self.gid = self.account.pw_gid
        self.base = Path(f'/opt/phcm-{uid}')
        self.policy = Path(f'/etc/playhard-code-mode/{uid}.json')
        self.exe = self.base / 'current/bin/hermes'
        self.options = dict(user=uid, group=self.gid, extra_groups=[], cwd='/')
        self.user_env = dict(ENV, HOME=self.account.pw_dir, USER=self.account.pw_name,
                             HERMES_HOME=str(home), XDG_RUNTIME_DIR=f'/run/user/{uid}',
                             DBUS_SESSION_BUS_ADDRESS=f'unix:path=/run/user/{uid}/bus')
        require(home.is_absolute() and home.resolve(strict=True) == home and home.stat().st_uid == uid
                and uid and self.gid, 'unexpected service profile')
        state = self.state()
        self.pid = pid = state['pid']
        require(type(pid) is int and pid > 1 and state['running'] and not state['multi']
                and 'telegram' in state['connections'], 'expected one running Telegram gateway for this profile')
        self.connections = state['connections']
        process = Path('/proc') / str(pid)
        require(process.stat().st_uid == uid and process.stat().st_gid == self.gid, 'gateway owner mismatch')
        cgroups = (process / 'cgroup').read_text().splitlines()
        path, = [line[3:] for line in cgroups if line.startswith('0::')]
        self.unit = Path(path).name
        require(re.fullmatch(r'hermes[a-zA-Z0-9@_.-]*\.service', self.unit), 'unsupported gateway unit')
        self.user_scope = f'/user@{uid}.service/' in path
        self.drop = (Path(self.account.pw_dir) / '.config/systemd/user' if self.user_scope else
                     Path('/etc/systemd/system')) / (self.unit + '.d') / JOB
        self.before = self.show()
        require(self.before['ControlGroup'] == path and self.before['MainPID'] == str(pid)
                and self.before['ActiveState'] == 'active', 'systemd gateway mismatch')
        if not self.user_scope:
            require(self.before['User'] in (str(uid), self.account.pw_name), 'unexpected systemd user')
        self.arguments = launch_args(self.before['ExecStart'])
        self.installed = str(self.drop) in self.before['DropInPaths'].split()
        self.new_cmd = f'{self.exe} {self.arguments}'
        self.contents = override_text(self.exe, self.arguments, self.before)
        self.original = self.base / 'original-unit.sha256'
        self.signature = definition(self.before)
        if self.installed:
            protected(self.base)
            require(self.original.is_file(), 'missing prior unit signature')
            self.change('match')
            self.match_new(self.before)
        require(self.installed or str(self.exe) not in self.before['ExecStart'], 'unmanaged service selector')
        self.check_policy()
        # Reuse the service's environment only after dropping privileges, never to run system commands.
        env = dict(entry.split('=', 1) for entry in os.fsdecode((process / 'environ').read_bytes()).split('\0')
                   if '=' in entry)
        require(env.get('HERMES_HOME') == str(home), 'ambiguous HERMES_HOME')
        for name in ('NOTIFY_SOCKET', 'WATCHDOG_PID', 'WATCHDOG_USEC', 'LISTEN_FDS', 'LISTEN_PID',
                     'PYTHONPATH', 'PYTHONHOME', 'VIRTUAL_ENV', 'INVOCATION_ID', 'JOURNAL_STREAM'):
            env.pop(name, None)
        self.probe_env = env

    def state(self):
        return self.profile('state')

    def profile(self, op):
        return json.loads(run([*PY, str(HERE / 'profile.py'), op, str(self.home)],
                              env=self.user_env, timeout=120, **self.options))

    def ctl(self, *args, timeout=30):
        prefix = ['/usr/bin/systemctl']
        if self.user_scope:
            return run([*prefix, '--user', *args], env=self.user_env, timeout=timeout, **self.options)
        return run([*prefix, *args], timeout=timeout)

    def show(self):
        fields = ('ActiveState,MainPID,Result,ExecMainStatus,ControlGroup,User,FragmentPath,DropInPaths,ExecStart,ExecStop,'
                  'ExecStopPost,NeedDaemonReload,WorkingDirectory,EnvironmentFiles')
        data = self.ctl('show', self.unit, '-p', fields)
        props = dict.fromkeys(fields.split(','), '')
        props.update(line.split('=', 1) for line in data.splitlines() if '=' in line)
        require(props['NeedDaemonReload'] == 'no', 'systemd has pending changes')
        return props

    def check_policy(self):
        if os.path.lexists(self.policy):
            protected(self.policy.parent)
            info = self.policy.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == self.gid
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in (0o640, 0o440)
                    and json.loads(self.policy.read_bytes()) == {
                        'home': str(self.home), 'policy': {'enabled': True, 'rules': {}, 'automatic_mcp_reads': True}},
                    'existing policy differs, automatic replacement refused')
        else:
            require(not self.installed, 'managed policy absent')

    def change(self, op):
        run([*PY, str(HERE / 'profile.py'), op, str(self.drop)], input=self.contents,
            **(self.options if self.user_scope else {}))

    def match_new(self, props):
        require(props['ExecStart'].startswith(f'{{ path={self.exe} ; argv[]={self.new_cmd} ; ignore_errors=no ; ')
                and props['ExecStart'].count('{ path=') == 1, 'launcher override did not take effect')

        for key, module in HOOKS.items():
            if self.before.get(key):
                expected = f'{{ path={self.exe} ; argv[]={self.exe} --run-module {module} ; ignore_errors=yes ; '
                require(props.get(key, '').startswith(expected) and props[key].count('{ path=') == 1,
                        'stop hook override did not take effect')
            else:
                require(not props.get(key), 'unexpected stop hook')

    def confirm(self, target):
        props = self.show()
        expected = set(self.before['DropInPaths'].split()) - {str(self.drop)}
        if target:
            expected.add(str(self.drop))
            self.match_new(props)
        else:
            require(definition(props) == self.original.read_text() and
                    launch_args(props['ExecStart']) == self.arguments and str(self.exe) not in props['ExecStart'],
                    'original launcher unavailable')
        require(set(props['DropInPaths'].split()) == expected and
                all(props[key] == self.before[key] for key in ('FragmentPath', 'User', 'WorkingDirectory',
                                                               'EnvironmentFiles')),
                'unit configuration changed')

    def ready(self, target):
        end = time.monotonic() + 180
        stable = None
        while time.monotonic() < end:
            time.sleep(2)
            with contextlib.suppress(OSError, KeyError, ValueError, subprocess.SubprocessError):
                state = self.state()
                props = self.show()
                pid = int(props['MainPID'])
                if props['ActiveState'] == 'failed':
                    raise CheckError('gateway startup failed')
                if (pid > 1 and props['ActiveState'] == 'active' and pid == state['pid']
                        and state['running'] and not state['multi']
                        and set(self.connections) <= set(state['connections'])):
                    if target:
                        require(Path(f'/proc/{pid}/exe').resolve(strict=True).is_relative_to(
                            (self.base / 'current/python').resolve(strict=True)), 'unexpected runtime')
                    if stable == pid:
                        self.confirm(target)
                        return
                    stable = pid
                else:
                    stable = None
        raise CheckError('gateway or Telegram readiness timed out')

    def probe(self, *args, runtime=None):
        runtime = runtime or self.base / 'current'
        text = run([str(runtime / 'python/bin/python3.14'), '-I', '-B', '-S', str(HERE / 'probe.py'),
                    str(runtime.resolve(strict=True)), *args], env=self.probe_env,
                   timeout=120, **self.options)
        return json.loads(next(line.removeprefix('PHCM_RESULT=') for line in reversed(text.splitlines())
                               if line.startswith('PHCM_RESULT=')))

    def manage(self, *args):
        return json.loads(run([*PY, str(HERE / 'phcm-install.py'), '--root', str(self.base),
                               '--gid', str(self.gid), *args], timeout=480))

    def prepare(self, progress):
        if not os.path.lexists(self.base / 'current'):
            require(not self.installed, 'installed release missing')
            progress('building')
            with tempfile.TemporaryDirectory(dir='/opt', prefix='.phcm-build-') as private:
                result = build(Path(private), self.uid, self.gid)
                progress('installing')
                manifest = result / 'integrity.json'
                self.manage('install', digest(manifest), str(result / 'payload'), str(manifest),
                            '--uid', str(self.uid), '--profile', str(self.home))
        progress('diagnostics')
        active = self.manage('diagnose', '--uid', str(self.uid))['active_release']
        self.check_policy()
        require(self.policy.exists(), 'missing profile policy')
        wanted = plugin_digest(HERE / 'ph_code_mode')
        current = plugin_digest(self.base / 'current/host/plugins/ph_code_mode')
        if current == wanted:
            return None
        require(self.installed and current == PREVIOUS_PLUGIN,
                'automatic update requires the unmodified managed v0.4.0 plugin')
        self.require_current(active)
        require(Path(f'/proc/{self.pid}/exe').resolve(strict=True).is_relative_to(
                (self.base / 'current/python').resolve(strict=True)), 'unexpected running release')
        progress('building')
        with tempfile.TemporaryDirectory(dir='/opt', prefix='.phcm-build-') as private:
            result = build(Path(private), self.uid, self.gid)
            manifest = result / 'integrity.json'
            candidate = digest(manifest)
            progress('staging')
            staged = self.manage('stage', candidate, str(result / 'payload'), str(manifest))
            require(staged['active_release'] == active, 'active release changed while staging')
        require(plugin_digest(self.payload(candidate) / 'host/plugins/ph_code_mode') == wanted,
                'staged plugin mismatch')
        return active, candidate

    def payload(self, release):
        require(re.fullmatch('[0-9a-f]{64}', release), 'invalid managed release')
        return self.base / 'releases' / release / 'payload'

    def require_current(self, release):
        require((self.base / 'current').readlink() == self.payload(release).relative_to(self.base),
                'active release changed')

    def activate(self, old, new):
        self.manage('activate', new, '--expect-current', old)
        self.require_current(new)
        self.manage('diagnose', '--uid', str(self.uid))
        self.require_current(new)

    def idle(self):
        for _ in range(90):
            state = self.state()
            require(state['pid'] == self.pid and state['running'] and not state['multi']
                    and self.connections == state['connections'], 'gateway changed while preparing')
            if not state['busy']:
                return
            time.sleep(2)
        raise CheckError('active request, no restart attempted')

    def switch(self, target, fingerprint, progress, upgrade=None):
        prior = True if upgrade else not target
        if upgrade:
            old, new = upgrade
            require(self.installed and target, 'invalid update')
            self.require_current(old)
        self.idle()
        self.check_policy()
        require(self.profile('digest')['hash'] == fingerprint, 'profile changed during installation')
        require(self.show() == self.before and not self.state()['busy'], 'service changed or busy')
        if target and not upgrade:
            protected(self.base)
            with tempfile.NamedTemporaryFile(dir=self.base, delete=False, mode='w') as stream:
                stream.write(self.signature)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(stream.name, self.original)
        changed = False
        progress('switching')
        try:
            self.confirm(prior)
            if upgrade:
                self.require_current(old)
            require(not self.state()['busy'], 'new work arrived')
            self.ctl('stop', self.unit, timeout=360)
            stopped = self.show()
            # Hermes without a systemd_stop_mark hook exits 1 on an orderly SIGTERM.
            unmarked = (not self.before['ExecStop'] and stopped['ActiveState'] == 'failed'
                        and stopped['Result'] == 'exit-code' and stopped['ExecMainStatus'] == '1')
            require(stopped['MainPID'] == '0' and (stopped['ActiveState'] == 'inactive' or unmarked),
                    'original service did not stop')
            require(self.profile('digest')['hash'] == fingerprint, 'profile changed on stop')
            if upgrade:
                # The original unit signature and launcher override must survive the update.
                self.activate(old, new)
            else:
                self.change('add' if target else 'remove')
                changed = True
                self.ctl('daemon-reload')
            self.confirm(target)
            self.check_policy()
            require(self.profile('digest')['hash'] == fingerprint, 'profile drift before service start')
            if upgrade:
                self.require_current(new)
            self.ctl('start', self.unit, timeout=200)
            self.ready(target)
            if upgrade:
                self.require_current(new)
            if target:
                self.probe()
            if upgrade:
                self.require_current(new)
            self.check_policy()
            require(self.profile('digest')['hash'] == fingerprint, 'profile changed on startup')
        except BaseException:
            progress('recovering')
            if upgrade:
                # Activation may have committed before its client timed out.
                if (self.base / 'current').readlink() == self.payload(new).relative_to(self.base):
                    self.confirm(True)
                    self.require_current(new)
                    self.ctl('stop', self.unit, timeout=360)
                    self.activate(new, old)
                self.require_current(old)
            elif changed:
                if self.show()['ActiveState'] not in ('inactive', 'failed'):
                    self.confirm(target)
                    self.ctl('stop', self.unit, timeout=360)
                self.change('remove' if target else 'add')
                self.ctl('daemon-reload')
            self.confirm(prior)
            self.check_policy()
            require(self.profile('digest')['hash'] == fingerprint, 'profile drift before service start')
            if upgrade:
                self.require_current(old)
            try:
                self.ctl('start', self.unit, timeout=200)
                self.ready(prior)
                if upgrade:
                    self.require_current(old)
                self.check_policy()
                require(self.profile('digest')['hash'] == fingerprint, 'restored service, check saved profile')
            except BaseException:
                if upgrade:
                    self.require_current(old)
                self.confirm(prior)
                self.ctl('stop', self.unit, timeout=360)
                raise
            progress('restored')
            raise


def execute(home, uid, chat, action, mode):
    require(os.getuid() == os.geteuid() == 0, 'administrator required')
    protected(HERE)
    runner = Service(Path(home), int(uid))
    target = action == 'install'
    if mode == 'check':
        require(target or runner.installed, 'nothing to roll back')
        if target:
            try:
                run(['/usr/bin/setpriv', '--no-new-privs', '/usr/bin/bwrap', '--unshare-net',
                     '--unshare-pid', '--die-with-parent', '--ro-bind', '/', '/', '/usr/bin/true'],
                    env=runner.user_env, timeout=20, **runner.options)
            except subprocess.SubprocessError:
                raise CheckError('Bubblewrap cannot start for this service account')
        return
    result = {'version': '0.4.1', 'action': action}
    def progress(step, **facts):
        result.update(stage=step, **facts)
        temp = HERE / '.result'
        temp.write_text(json.dumps(result) + '\n')
        temp.chmod(0o640)
        os.chown(temp, 0, runner.gid)
        os.replace(temp, HERE / 'result.json')
        print(step, flush=True)

    def interrupted(sig, frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise CheckError('installation interrupted')

    signal.signal(signal.SIGTERM, interrupted)
    progress('preparing')
    try:
        initial = runner.profile('digest')['hash']
        upgrade = runner.prepare(progress) if target else None
        if upgrade:
            progress('upgrade_staged', previous_release=upgrade[0], candidate_release=upgrade[1])
        require(initial == runner.profile('digest')['hash'], 'profile changed during setup')
        progress('backing_up')
        copy = runner.profile('backup')
        result['backup'] = copy['backup']
        require(copy['hash'] == initial, 'profile changed during backup')
        if target:
            progress('checking_plugins_and_mcp')
            facts = runner.probe(runtime=runner.payload(upgrade[1]) if upgrade else None)
            progress('verified', **facts)
        if runner.installed != target or upgrade:
            runner.switch(target, initial, progress, upgrade)
        else:
            runner.ready(target)
            require(initial == runner.profile('digest')['hash'], 'profile changed on verification')
        message = ('Code Mode 0.4.1 установлен. Telegram подключён. Настройки и файлы плагинов совпали. '
                   f'Проверено MCP-серверов — {facts["mcp"]}. Методов с пометкой чтения — {facts["eligible"]}.'
                   if target else 'Прежний запуск Hermes восстановлен. Telegram подключён.')
        progress('installed' if target else 'rolled_back', profile_unchanged=True)
    except BaseException as exc:
        where = result['stage']
        state = ('manual_check' if where in ('recovering', 'switching') else
                 'restored' if where == 'restored' else 'stopped')
        progress(state, failed_at=where, reason=str(exc) if isinstance(exc, CheckError) else type(exc).__name__)
        message = 'Установка не завершена. ' + {
            'manual_check': 'Проверь службу Hermes и резервную копию.',
            'restored': 'Прежний запуск восстановлен, Telegram подключён.',
            'stopped': 'Переключения не было.'}[state] + ' Этап — ' + where
        raise
    finally:
        if chat != '-' and result['stage'] not in ('preparing', 'building'):
            try:
                sent = runner.probe(chat, message)['sent']
            except Exception:
                sent = False
            progress(result['stage'], notified=sent)


if __name__ == '__main__':
    try:
        execute(*sys.argv[1:])
    except Exception as error:
        # Do not echo child arguments, API responses or environment values.
        sys.exit(str(error) if isinstance(error, CheckError) else type(error).__name__)
