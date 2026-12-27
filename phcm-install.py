#!/usr/bin/env python3
"""Manage protected, relocatable Hermes Code Mode payloads on Linux."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import pwd
import re
import shutil
import stat
import subprocess
import tempfile

DIGEST = re.compile(r'[0-9a-f]{64}')
MARKER = '.phcm-installation-v1'
REQUIRED = ('bin/hermes', 'host/.phcm-managed-release',
            'host/plugins/ph_code_mode/__init__.py', 'python/bin/python3.14',
            'libexec/hermes', 'manifest.json')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def protected_directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f'Expected a root-owned directory without group or world write access: {path}')


def protected_path(path):
    require(path.is_absolute() and path == path.resolve(strict=True),
            f'Use a canonical absolute directory: {path}')
    for parent in (*reversed(path.parents), path):
        protected_directory(parent)


def ensure_directory(path):
    try:
        path.mkdir(mode=0o755)
    except FileExistsError:
        return
    path.chmod(0o755)


def require_traversal(path, group):
    for directory in (*path.parents, path):
        info = directory.stat()
        mask = stat.S_IXGRP if info.st_gid == group else stat.S_IXOTH
        require(info.st_mode & mask, f'Service group cannot traverse: {directory}')


def read_manifest(path, expected):
    require(stat.S_ISREG(path.lstat().st_mode), 'Integrity manifest must be a regular file')
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == expected, 'Integrity manifest digest mismatch')
    rows = json.loads(raw)
    require(isinstance(rows, list), 'Integrity manifest must contain a list')
    result = {}
    for row in rows:
        name = row['path']
        relative = PurePosixPath(name)
        require(not relative.is_absolute() and '..' not in relative.parts
                and relative.as_posix() == name and name != '.' and name not in result,
                f'Invalid or duplicate payload path: {name}')
        mode = int(row['mode'], 8)
        kind = row['kind']
        require(kind in ('directory', 'link', 'file') and 0 <= mode <= 0o777
                and (kind == 'link' or not mode & 0o022),
                f'Invalid payload type or mode: {name}')
        result[name] = row
    require(all(name in result and result[name]['kind'] == 'file' for name in REQUIRED),
            'Required release files are missing from the manifest')
    return result


def verify_payload(root, rows, group=None):
    protected_directory(root)
    unseen = set(rows)
    for directory, directories, files in os.walk(root, followlinks=False):
        for name in (*directories, *files):
            path = Path(directory, name)
            relative = path.relative_to(root).as_posix()
            require(relative in unseen, f'Unexpected payload path: {relative}')
            unseen.remove(relative)
            row = rows[relative]
            info = path.lstat()
            require(info.st_uid == 0 and (group is None or info.st_gid == group),
                    f'Unexpected ownership: {relative}')
            require(stat.S_IMODE(info.st_mode) == int(row['mode'], 8),
                    f'Payload mode mismatch: {relative}')
            if row['kind'] == 'link':
                require(stat.S_ISLNK(info.st_mode) and os.readlink(path) == row['target']
                        and path.resolve(strict=True).is_relative_to(root),
                        f'Invalid payload link: {relative}')
            elif row['kind'] == 'directory':
                require(stat.S_ISDIR(info.st_mode), f'Invalid payload directory: {relative}')
            else:
                require(stat.S_ISREG(info.st_mode) and digest(path) == row['sha256'],
                        f'Payload digest mismatch: {relative}')
    require(not unseen, 'Payload paths are missing')


def active_release(root):
    current = root / 'current'
    if not current.is_symlink():
        require(not current.exists(), 'The current selector is not a symbolic link')
        return None
    require(current.lstat().st_uid == 0, 'The current selector must be root-owned')
    target = PurePosixPath(os.readlink(current))
    require(len(target.parts) == 3 and target.parts[0] == 'releases'
            and DIGEST.fullmatch(target.parts[1]) and target.parts[2] == 'payload',
            'Unexpected current selector')
    return target.parts[1]


def verify_release(root, release, group):
    directory = root / 'releases' / release
    protected_directory(directory)
    require({p.name for p in directory.iterdir()} == {'payload', 'integrity.json'},
            'Release directory contains unmanaged files')
    for path in (directory, directory / 'payload'):
        info = path.lstat()
        require(info.st_gid == group and stat.S_IMODE(info.st_mode) == 0o750,
                f'Unexpected release group or mode: {path}')
    manifest = directory / 'integrity.json'
    info = manifest.lstat()
    require(info.st_uid == 0 and stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022,
            'Installed integrity manifest is not protected')
    rows = read_manifest(manifest, release)
    verify_payload(directory / 'payload', rows, group)


def require_inactive(root, release):
    payload = root / 'releases' / release / 'payload'
    prefix = os.fsencode(payload) + b'/'
    for pid in Path('/proc').iterdir():
        if not pid.name.isdecimal():
            continue
        try:
            executable = os.fsencode(os.readlink(pid / 'exe'))
        except (FileNotFoundError, ProcessLookupError):
            continue
        require(not executable.startswith(prefix), f'Release executable still running under PID {pid.name}')


def initialize(root, group, create):
    marker = root / MARKER
    identity = f'{group}\n'
    if create and not os.path.lexists(marker):
        require(not any(root.iterdir()), 'First install requires an empty dedicated directory')
        with marker.open('x', encoding='ascii') as stream:
            stream.write(identity)
        marker.chmod(0o644)
    info = marker.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            and marker.read_text(encoding='ascii') == identity, 'Installation marker or group mismatch')


def select_release(root, release):
    with tempfile.TemporaryDirectory(prefix='.selector-', dir=root) as temp:
        link = Path(temp) / 'current'
        link.symlink_to(f'releases/{release}/payload')
        os.replace(link, root / 'current')


def publish(root, source, manifest, release, group):
    protected_path(source)
    protected_path(manifest.parent)
    rows = read_manifest(manifest, release)
    verify_payload(source, rows)
    releases = root / 'releases'
    final = releases / release
    if os.path.lexists(final):
        verify_release(root, release, group)
        return
    with tempfile.TemporaryDirectory(prefix='.incoming-', dir=releases) as temp:
        stage = Path(temp) / 'release'
        stage.mkdir(mode=0o700)
        payload = stage / 'payload'
        subprocess.run(['/usr/bin/cp', '-RP', '--no-preserve=mode,ownership,timestamps,links,xattr,context',
                        '--reflink=auto', '--', str(source), str(payload)], check=True)
        for directory, directories, files in os.walk(payload, followlinks=False):
            for name in (*directories, *files):
                path = Path(directory, name)
                os.chown(path, 0, group, follow_symlinks=False)
                if not path.is_symlink():
                    path.chmod(int(rows[path.relative_to(payload).as_posix()]['mode'], 8))
        os.chown(payload, 0, group)
        os.chmod(payload, 0o750)
        shutil.copyfile(manifest, stage / 'integrity.json')
        os.chown(stage, 0, group)
        os.chmod(stage, 0o750)
        verify_payload(payload, read_manifest(stage / 'integrity.json', release), group)
        os.replace(stage, final)


def verify_service_user(root, release, uid, group):
    require(uid > 0, 'Use a non-root service UID')
    launcher = root / 'releases' / release / 'payload' / 'bin' / 'hermes'
    identity = ['/usr/bin/setpriv', '--reuid', str(uid), '--regid', str(group),
                '--clear-groups', '--no-new-privs']
    with tempfile.TemporaryDirectory(prefix='phcm-diagnose-') as temp:
        os.chown(temp, uid, group)
        env = {'PATH': '/usr/bin:/bin', 'HOME': temp, 'HERMES_HOME': temp}
        runtime = subprocess.check_output([*identity, str(launcher), '--verify-sealed-runtime'],
                                          env=env, text=True, timeout=20)
        checks = json.loads(runtime)
        require(checks == {'sealed_python': True, 'sealed_dependencies': True, 'managed_release_marker': True},
                'Hermes runtime verification failed')
        subprocess.run([*identity, '/usr/bin/bwrap', '--unshare-net', '--unshare-pid',
                        '--die-with-parent', '--ro-bind', '/', '/', '/usr/bin/true'],
                       env=env, check=True, timeout=20)
    return checks | {'bubblewrap_namespace': True}


def policy_location(uid, group, profile):
    require(uid > 0 and pwd.getpwuid(uid).pw_gid == group, 'Use the service UID and primary GID')
    require(profile.is_absolute() and profile == profile.resolve(strict=True)
            and profile.is_dir() and profile.stat().st_uid == uid,
            'Use the canonical Hermes profile directory owned by the service UID')
    directory = Path('/etc/playhard-code-mode')
    protected_path(directory.parent)
    directory.mkdir(mode=0o755, exist_ok=True)
    protected_path(directory)
    return directory / f'{uid}.json'


READ_DEFAULT = {'enabled': True, 'rules': {}, 'automatic_mcp_reads': True}
TITLE_MODE = {'upservice_title_only': True}


def provision_read_policy(uid, group, profile):
    """Create the read-only default for one profile if it has no admin policy."""
    target = policy_location(uid, group, profile)
    policy = {'home': str(profile), 'policy': READ_DEFAULT}
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=target.parent) as stream:
        os.fchown(stream.fileno(), 0, group)
        os.fchmod(stream.fileno(), 0o640)
        json.dump(policy, stream)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
        try:
            os.link(stream.name, target)
        except FileExistsError:
            return 'existing_policy_preserved'
    return 'automatic_read_enabled'


def set_title_policy(uid, group, profile, *, enabled, bundled=False):
    """Toggle only the installer-owned policy shapes for this exact profile."""
    target = policy_location(uid, group, profile)
    lock = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(target, flags), 'rb') as stream:
            meta = os.fstat(stream.fileno())
            require(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and meta.st_gid == group
                    and meta.st_nlink == 1 and stat.S_IMODE(meta.st_mode) in (0o440, 0o640),
                    'Unexpected policy ownership or permissions')
            raw = stream.read(262145)
        require(len(raw) <= 262144, 'Policy is too large')
        document = json.loads(raw)
        modes = [READ_DEFAULT, {**READ_DEFAULT, **TITLE_MODE},
                 {**READ_DEFAULT, **TITLE_MODE, 'bundled_upservice_connector': True}]
        require(set(document) == {'home', 'policy'} and document['home'] == str(profile)
                and any(json.dumps(document['policy'], sort_keys=True) == json.dumps(mode, sort_keys=True)
                        for mode in modes),
                'This command preserves custom policies. Use the installer-generated read policy.')
        policy = {**READ_DEFAULT, **TITLE_MODE} if enabled else READ_DEFAULT
        if enabled and bundled:
            policy['bundled_upservice_connector'] = True
        if enabled:
            ledger = profile / 'phcm-state'
            if not os.path.lexists(ledger):
                subprocess.run(['/usr/bin/setpriv', '--reuid', str(uid), '--regid', str(group),
                                '--clear-groups', '--no-new-privs', '/usr/bin/mkdir', '-m', '0700', '--',
                                str(ledger)], check=True)
            info = ledger.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700,
                    'Expected a service-owned phcm-state directory with mode 0700')
        if document['policy'] == policy:
            return
        with tempfile.TemporaryDirectory(prefix='.phcm-policy-', dir=target.parent) as scratch:
            candidate = Path(scratch) / 'policy.json'
            with candidate.open('x', encoding='utf-8') as output:
                os.fchown(output.fileno(), 0, group)
                os.fchmod(output.fileno(), stat.S_IMODE(meta.st_mode))
                json.dump({'home': str(profile), 'policy': policy}, output)
                output.write('\n')
                output.flush()
                os.fsync(output.fileno())
            os.replace(candidate, target)
            os.fsync(lock)
    finally:
        os.close(lock)



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path, help='Dedicated absolute installation directory')
    parser.add_argument('--gid', required=True, type=int, help='Primary group of the Hermes service user')
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('install', 'stage', 'update'):
        action = commands.add_parser(command)
        action.add_argument('release', help='Trusted SHA-256 of the integrity manifest')
        action.add_argument('payload', type=Path)
        action.add_argument('manifest', type=Path)
        if command in ('install', 'update'):
            action.add_argument('--uid', type=int)
            action.add_argument('--profile', type=Path)
    for command in ('activate', 'remove'):
        action = commands.add_parser(command)
        action.add_argument('release', help='Installed release digest')
    for command in ('enable-upservice-title', 'disable-upservice-title'):
        action = commands.add_parser(command)
        action.add_argument('--uid', type=int, required=True)
        action.add_argument('--profile', type=Path, required=True)
        if command == 'enable-upservice-title':
            action.add_argument('--bundled-connector', action='store_true',
                                help='Use the included single-task connector if none is configured')
    diagnostics = commands.add_parser('diagnose')
    diagnostics.add_argument('--uid', type=int, help='Also check the runtime and Bubblewrap as this service UID')
    commands.add_parser('disable')
    args = parser.parse_args()
    try:
        require(os.getuid() == os.geteuid() == 0, 'Run the installer as root')
        require(platform.system() == 'Linux' and platform.machine() == 'x86_64',
                'This payload requires Linux x86_64')
        require(args.gid > 0, 'Use a non-root primary group')
        if args.command in ('install', 'stage', 'update') or (
            args.command == 'diagnose' and args.uid is not None
        ):
            require(all(os.access(path, os.X_OK) for path in ('/usr/bin/bwrap', '/usr/bin/prlimit', '/usr/bin/python3')),
                    'Missing Bubblewrap, prlimit or system Python')
        if args.command in ('install', 'update'):
            require((args.uid is None) == (args.profile is None), 'Use --uid and --profile together')
        root = args.root
        require(root.is_absolute() and root == root.resolve(), 'Use a canonical absolute installation directory')
        protected_path(root.parent)
        if args.command == 'install':
            ensure_directory(root)
        protected_path(root)
        require_traversal(root, args.gid)
        initialize(root, args.gid, args.command == 'install')
        lock_path = root / '.lock'
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, 'rb') as lock:
            info = os.fstat(lock.fileno())
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                    'Invalid installation lock')
            fcntl.flock(lock, fcntl.LOCK_EX)
            releases = root / 'releases'
            if args.command == 'install':
                ensure_directory(releases)
            protected_directory(releases)
            require_traversal(releases, args.gid)
            active = active_release(root)
            checks = None
            title_mode = None
            automatic_read = None
            release = getattr(args, 'release', None)
            require(release is None or DIGEST.fullmatch(release), 'Expected a lowercase SHA-256 digest')
            if args.command in ('install', 'stage', 'update'):
                if args.command == 'install':
                    require(active in (None, release), 'Use update for an active installation')
                if args.command == 'update':
                    require(active is not None, 'Use install or activate if the installation is disabled')
                publish(root, args.payload, args.manifest, release, args.gid)
                switching = args.command != 'stage' and active != release
                if switching and active is not None:
                    require_inactive(root, active)
                if args.command in ('install', 'update') and args.uid is not None:
                    automatic_read = provision_read_policy(args.uid, args.gid, args.profile)
                if switching:
                    select_release(root, release)
            elif args.command == 'activate':
                verify_release(root, release, args.gid)
                if active != release:
                    if active is not None:
                        require_inactive(root, active)
                    select_release(root, release)
            elif args.command == 'disable' and active is not None:
                require_inactive(root, active)
                (root / 'current').unlink()
            elif args.command == 'remove':
                require(active != release, 'Disable this release or activate another release before removing it')
                require_inactive(root, release)
                verify_release(root, release, args.gid)
                with tempfile.TemporaryDirectory(prefix='.retired-', dir=releases) as temp:
                    os.replace(releases / release, Path(temp) / 'release')
            elif args.command in ('enable-upservice-title', 'disable-upservice-title'):
                title_mode = args.command == 'enable-upservice-title'
                if title_mode:
                    require(active is not None, 'Install and activate the managed release first')
                    release_payload = releases / active / 'payload'
                    verify_release(root, active, args.gid)
                    marker = release_payload / 'host/plugins/ph_code_mode/upservice-title-v1'
                    require(marker.is_file() and marker.read_bytes() == b'phcm-upservice-title-v1\n',
                            'The active release has no Upservice title-only capability')
                set_title_policy(args.uid, args.gid, args.profile, enabled=title_mode,
                                 bundled=getattr(args, 'bundled_connector', False))
            elif args.command == 'diagnose':
                if active is not None:
                    verify_release(root, active, args.gid)
                if args.uid is not None:
                    require(active is not None, 'There is no active release to check as the service user')
                    checks = verify_service_user(root, active, args.uid, args.gid)
            result = {'operation': args.command, 'active_release': active_release(root)}
            if title_mode is not None:
                result['upservice_title_enabled'] = title_mode
            if automatic_read is not None:
                result['automatic_read'] = automatic_read
            if checks is not None:
                result['service_user_checks'] = checks
            print(json.dumps(result))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'{error}\n')


if __name__ == '__main__':
    main()
