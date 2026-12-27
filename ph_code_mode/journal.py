"""Synchronous broker metadata journal, independent of host logging."""
import fcntl
import json
import os
import re
import stat
import time

from hermes_constants import get_hermes_home


def record(event, phase):
    entry = dict(time_ns=time.time_ns(), phase=phase, run=event['run'],
                 step=event['step'], tool=event['tool'])
    if 'operation' in event or phase == 'verification':
        key = event.get('operation')
        if type(key) is not str or not re.fullmatch('[0-9a-f]{64}', key):
            raise ValueError('audit')
        entry['operation'] = key
        if phase == 'verification' and event.get('status') not in (
                'verified', 'unknown', 'failed', 'denied', 'approval_required'):
            raise ValueError('audit')
    if phase in ('outcome', 'verification'):
        entry['status'] = event['status']
    line = json.dumps(entry, separators=(',', ':')).encode('ascii') + b'\n'
    try:
        _append(line)
    except OSError:
        raise ValueError('audit') from None


def _append(line):
    home = os.open(get_hermes_home(), os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        directory = os.fstat(home)
        if directory.st_uid != os.geteuid() or directory.st_mode & 0o022:
            raise ValueError('audit')
        flags = os.O_APPEND | os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open('ph_code_mode.audit.jsonl', flags, 0o600, dir_fd=home)
        try:
            # Serialize the tail check and append, never across a dispatch.
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
                raise ValueError('audit')
            if info.st_size and os.pread(fd, 1, info.st_size - 1) != b'\n':
                raise ValueError('audit')
            if os.write(fd, line) != len(line):
                raise ValueError('audit')
            os.fsync(fd)
            os.fsync(home)
        finally:
            os.close(fd)
    finally:
        os.close(home)