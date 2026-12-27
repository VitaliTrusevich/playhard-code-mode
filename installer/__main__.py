"""Start a self-contained installation job outside the gateway's service."""
import argparse
import hashlib
import os
from pathlib import Path
import platform
import pwd
import shutil
import subprocess
import sys
import tempfile
import zipfile


def check(ok, reason):
    if not ok:
        raise SystemExit(reason)


def launch():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True, help='Current HERMES_HOME')
    parser.add_argument('--chat', default='', help='Optional private Telegram chat ID for the result')
    parser.add_argument('--rollback', action='store_true', help='Return to the original service')
    args = parser.parse_args()
    check(sys.version_info >= (3, 11) and platform.system() == 'Linux' and platform.machine() == 'x86_64',
          'Requires Linux x86-64 and system Python 3.11+')
    check(not args.chat or (args.chat.isascii() and args.chat.isdecimal() and 0 < int(args.chat) < 2**53),
          'Use only the current private Telegram chat ID')
    check(args.profile.is_absolute() and args.profile == args.profile.resolve(strict=True)
          and args.profile.is_dir(), 'Expected an absolute canonical HERMES_HOME')
    uid = args.profile.stat().st_uid
    check(uid > 0 and os.getuid() in (0, uid) and pwd.getpwuid(uid).pw_gid > 0,
          'Use the non-root service account and its own profile')
    check(Path('/run/systemd/system').is_dir(), 'No systemd manager here. Run on the server hosting the gateway.')
    for program in ('python3', 'systemctl', 'systemd-run', 'setpriv') + (
            () if args.rollback else ('bwrap', 'prlimit', 'git', 'tar', 'bash')):
        check(os.access('/usr/bin/' + program, os.X_OK), 'Missing executable: ' + program)
    if os.geteuid():
        check(os.access('/usr/bin/sudo', os.X_OK), 'An administrator must run the verified installer on the host')
        # sudo never opens a path inside a user-writable directory as root.
        blob = Path(sys.argv[0]).read_bytes()
        bootstrap = """
import hashlib, subprocess, sys, tempfile
from pathlib import Path
data = sys.stdin.buffer.read(1048576)
if hashlib.sha256(data).hexdigest() != sys.argv[1]:
    raise SystemExit('Installer checksum mismatch')
with tempfile.TemporaryDirectory(dir='/run') as folder:
    f = Path(folder) / 'setup.pyz'
    f.write_bytes(data)
    sys.exit(subprocess.call(['/usr/bin/python3','-I','-B',str(f),*sys.argv[2:]]))
"""
        result = subprocess.run(['/usr/bin/sudo', '-n', '--', '/usr/bin/python3', '-I', '-B', '-c',
                                 bootstrap, hashlib.sha256(blob).hexdigest(), *sys.argv[1:]], input=blob)
        if result.returncode:
            sys.exit('Setup did not start. Check the error above. If sudo is unavailable, ask the host administrator.')
        return
    os.umask(0o022)
    base = Path('/opt')
    check(base.resolve() == base and base.stat().st_uid == 0 and not base.stat().st_mode & 0o022,
          'Unprotected /opt')
    location = Path(tempfile.mkdtemp(dir=base, prefix=f'phcm-job-{uid}-'))
    try:
        with zipfile.ZipFile(sys.argv[0]) as bundle:
            bundle.extractall(location)
        location.chmod(0o755)
        cmd = ['/usr/bin/python3', '-I', '-B', str(location / 'service.py'), str(args.profile),
               str(uid), args.chat or '-', 'rollback' if args.rollback else 'install']
        subprocess.run(cmd + ['check'], check=True)
        subprocess.run(['/usr/bin/systemd-run', '--quiet', '--collect', '--unit', f'phcm-setup-{uid}',
                        '--description=PLAY HARD CODE MODE setup', '--', *cmd, 'run'], check=True)
    except BaseException:
        shutil.rmtree(location)
        raise
    print(f'Job accepted, installation NOT confirmed yet. Status: {location}/result.json')


if __name__ == '__main__':
    try:
        launch()
    except subprocess.CalledProcessError:
        sys.exit('Setup not started. See preflight error or check for an existing job.')
    except (KeyError, OSError) as error:
        sys.exit(f'Setup unavailable ({type(error).__name__}). Check the service account and server prerequisites.')
