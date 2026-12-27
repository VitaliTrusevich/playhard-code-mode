"""Profile and user-unit I/O. Always runs without administrator privileges for user files."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import time


def fingerprint(home, backup=False):
    paths = [home / n for n in ('config.yaml', 'config.yml', '.env', 'gateway.json', 'SOUL.md',
                                 'mcp.json', 'plugins', 'config.d', 'mcp_servers.json')]
    target = Path(tempfile.mkdtemp(prefix='.phcm-before-', dir=home)) if backup else None
    checksum = hashlib.sha256()
    for path in paths:
        if not os.path.lexists(path):
            continue
        rel = path.relative_to(home)
        dest = target / rel if target else None
        meta = path.lstat()
        checksum.update(json.dumps([str(rel), meta.st_mode, meta.st_uid, meta.st_gid]).encode())
        if path.is_symlink():
            raise ValueError('automatic backup requires regular settings and plugin files')
        elif path.is_dir():
            if dest:
                dest.mkdir(mode=0o700)
            paths.extend(sorted(p for p in path.iterdir()
                                if p.name != '__pycache__' and not p.name.endswith('.pyc')))
        elif path.is_file():
            if dest:
                shutil.copy2(path, dest)
            with (dest or path).open('rb') as stream:
                checksum.update(hashlib.file_digest(stream, 'sha256').digest())
        else:
            raise ValueError('special file inside plugin tree')
    return dict(hash=checksum.hexdigest(), backup=target.name if target else None)


def state(home):
    record = json.loads((home / 'gateway_state.json').read_text())
    if record.get('kind') != 'hermes-gateway' or record['hermes_home'] != str(home):
        raise ValueError('profile mismatch')
    busy = (record.get('active_agents') != 0 or bool(record.get('active_work'))
            or record.get('restart_requested') is not False)
    db = home / 'state.db'
    if not busy and db.is_file():
        conn = sqlite3.connect(db.as_uri() + '?mode=ro', uri=True, timeout=3)
        try:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_turn_leases'").fetchone():
                busy = bool(conn.execute('SELECT 1 FROM session_turn_leases WHERE expires_at>? LIMIT 1',
                                         (time.time(),)).fetchone())
        finally:
            conn.close()
    return dict(pid=record['pid'], running=record['gateway_state'] == 'running', busy=busy,
                multi=bool(record.get('served_profiles') or record.get('parked_profiles')),
                connections=sorted(k for k, v in record['platforms'].items() if v.get('state') == 'connected'))


def override(path, action, text):
    data = text.encode()
    if action == 'add':
        path.parent.mkdir(mode=0o755, exist_ok=True)
        if not os.getuid():
            for p in (path.parent, *path.parent.parents):
                meta = p.lstat()
                if not stat.S_ISDIR(meta.st_mode) or meta.st_uid or meta.st_mode & 0o022:
                    raise ValueError('unprotected system unit directory')
        with tempfile.NamedTemporaryFile(dir=path.parent) as tmp:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o644)
            os.fsync(tmp.fileno())
            os.link(tmp.name, path)
    else:
        if path.is_symlink() or path.read_bytes() != data:
            raise ValueError('override changed')
        if action == 'remove':
            path.unlink()


if __name__ == '__main__':
    action, arg = sys.argv[1:3]
    if action in ('add', 'remove', 'match'):
        override(Path(arg), action, sys.stdin.read())
    elif not os.getuid():
        sys.exit('Refusing a privileged profile read')
    elif action == 'state':
        print(json.dumps(state(Path(arg))))
    elif action in ('digest', 'backup'):
        print(json.dumps(fingerprint(Path(arg), action == 'backup')))
