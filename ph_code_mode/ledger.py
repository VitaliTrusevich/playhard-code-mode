"""Local Linux ledger. Provision a stable private directory on durable storage.

Only a True claim permits dispatch. Never recover by deleting or restoring
logs. The initialization marker detects missing copies, not rollback or
loss of the entire directory (including the marker).
"""
import fcntl
import hashlib
import os
import stat
from contextlib import ExitStack, contextmanager
import re
import time
from pathlib import Path

REFUSALS = ('denied', 'approval_required')


def _has_write_evidence(entry):
    state, identifier = entry
    return identifier is not None or state in ('ack', 'ack_unknown')


def _lock(fd):
    # Other events hold this lock briefly. Failing at once could strand a write
    # that was already sent; a stuck holder must still fail closed.
    deadline = time.monotonic() + 5
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


class PlanConflict(ValueError):
    """The request is already bound to a different plan."""


class Ledger:
    def __init__(self, directory: Path):
        self.directory = directory.absolute()
        self._identity = self.directory.lstat()
        _check_directory(self._identity)

    def status(self, key: str) -> str | None:
        return self.entry(key)[0]

    def entry(self, key: str) -> tuple[str | None, int | None]:
        state, identifier = self._access(key, None)
        return {'ack': 'pending', 'ack_unknown': 'unknown', 'conflict': 'unknown'}.get(state, state), identifier

    def _ack_update(self, key):
        self._access(key, 'ack')

    def _can_reconcile_update(self, key):
        return self._access(key, None)[0] in ('ack', 'ack_unknown')

    @contextmanager
    def batch(self, request_id):
        if type(request_id) is not str or not re.fullmatch('[a-f0-9]{32}', request_id):
            raise ValueError('invalid request')
        with ExitStack() as stack:
            directory = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, directory)
            info = os.fstat(directory)
            _check_directory(info)
            if not os.path.samestat(info, self._identity):
                raise ValueError('replaced directory')
            # Fixed stripes bound inode usage. Never unlink a held lock.
            name = 'batch.' + request_id[:2]
            try:
                lock = _open_log(stack, directory, name, True)
            except FileExistsError:
                lock = _open_log(stack, directory, name, False)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield lock

    def bind_plan(self, request_id, keys):
        if not keys or len(set(keys)) != len(keys) or not all(re.fullmatch('[a-f0-9]{64}', k) for k in keys):
            raise ValueError('invalid plan')
        key = hashlib.sha256(('request:' + request_id).encode()).hexdigest()
        # Preserve singleton/route bindings. Old multi-key digests discarded
        # order: never let a sorted replay silently adopt an ambiguous plan.
        prefix = 'ordered-v1:' if len(keys) > 1 else ''
        digest = hashlib.sha256((prefix + ''.join(keys)).encode()).hexdigest()
        self._access(key, 'plan ' + digest)

    def claim(self, key: str) -> bool:
        return self._access(key, 'pending')[0] is None

    def receipt(self, key: str, identifier: int) -> None:
        if type(identifier) is not int or not 0 < identifier < 2**63:
            raise ValueError('invalid identifier')
        self._access(key, f'receipt {identifier}')

    def reconcile(self, key: str) -> None:
        self._access(key, 'reconciled')

    def _duplicate_receipt(self, key, previous, identifier):
        # A single mirrored event records the second receipt and retires both.
        if type(identifier) is not int or type(previous) is not str:
            raise ValueError('invalid duplicate')
        self._access(key, f'conflict {previous} {identifier}')

    def finish(self, key: str, state: str) -> None:
        if type(state) is not str or state not in ('verified', 'unknown', *REFUSALS):
            raise ValueError('invalid state')
        self._access(key, state)

    def _access(self, key, state):
        if type(key) is not str or not re.fullmatch('[0-9a-f]{64}', key):
            raise ValueError('invalid key')
        with ExitStack() as stack:
            directory = os.open(self.directory, os.O_DIRECTORY | os.O_NOFOLLOW)
            stack.callback(os.close, directory)
            info = os.fstat(directory)
            _check_directory(info)
            if not os.path.samestat(info, self._identity):
                raise ValueError('replaced directory')
            _lock(directory)
            names = ('ledger', 'ledger.mirror')
            files = set(os.listdir(directory))
            verifying = '.ledger-verification-pending'
            if verifying in files:
                raise ValueError('unconfirmed verification')
            marker = '.ledger-initialized'
            initialized = marker in files
            logs = {name: _open_log(stack, directory, name, False)
                    for name in names if name in files}
            has_bytes = any(os.fstat(log.fileno()).st_size for log in logs.values())
            if (initialized or has_bytes) and len(logs) != len(names):
                raise ValueError('incomplete ledger')
            if initialized or has_bytes:
                states = _read(*(logs[name] for name in names))
                if not initialized:
                    # Intact legacy pair, or interruption before marker publication.
                    for log in logs.values():
                        os.fsync(log.fileno())
                    os.fsync(directory)
                    _sync_marker(stack, directory, marker)
                    initialized = True
            else:
                # No operation can have been dispatched from a virgin store:
                # the first claim is returned only after durable publication.
                if state != 'pending' and not (state or '').startswith('plan '):
                    if state is None:
                        return None, None
                    raise ValueError('not pending')
                states = {}
                for name in names:
                    if name not in logs:
                        logs[name] = _open_log(stack, directory, name, True)
            logs = [logs[name] for name in names]
            current = states.get(key, (None, None))
            if (state or '').startswith('plan ') and (current[0] or '').startswith('plan '):
                if current[0] != state:
                    raise PlanConflict('incompatible plan binding')
                return current
            if state is None or (state == 'pending' and current[0] is not None):
                return current
            if state in ('verified', 'reconciled') and not _has_write_evidence(current):
                raise ValueError('missing acknowledgment')
            if not _apply(states, key, state):
                return current
            confirms = states[key][0] == 'verified'
            # Publish the guard before writing success. After an interrupted
            # sync matching journal bytes alone cannot establish durability.
            if confirms:
                _sync_marker(stack, directory, verifying)
            # A torn append or mismatched mirror must block future dispatch.
            record = f'{key} {state}\n'.encode('ascii')
            for log in logs:
                if log.write(record) != len(record):
                    raise OSError('short ledger write')
                log.flush()
                os.fsync(log.fileno())
            os.fsync(directory)
            if not initialized:
                _sync_marker(stack, directory, marker)
            if confirms:
                os.unlink(verifying, dir_fd=directory)
                os.fsync(directory)
            return current


def _sync_marker(stack, directory, name):
    marker = _open_log(stack, directory, name, True)
    os.fsync(marker.fileno())
    os.fsync(directory)


def _check_directory(info):
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077):
        raise ValueError('unsafe directory')


def _open_log(stack, directory, name, create):
    flags = os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(name, flags, 0o600, dir_fd=directory)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
        raise ValueError('unsafe ledger')
    log = stack.enter_context(os.fdopen(fd, 'r+b', closefd=False))
    log.seek(0)
    return log


def _transition(current, event):
    state, identifier = current
    if state is None and re.fullmatch('plan [a-f0-9]{64}', event):
        return event, None
    if event == 'pending' and state is None:
        return 'pending', None
    if event == 'reconciled' and state in ('pending', 'unknown', 'ack', 'ack_unknown'):
        return 'verified', identifier
    if state == 'pending' and identifier is None and event == 'ack':
        return 'ack', None
    if state == 'ack' and event in ('verified', 'unknown'):
        return ('verified' if event == 'verified' else 'ack_unknown'), None
    if state == 'pending':
        if identifier is None and event in REFUSALS:
            return event, None
        if event in ('verified', 'unknown'):
            return event, identifier
        match = re.fullmatch(r'receipt ([1-9][0-9]{0,18})', event)
        if identifier is None and match and int(match[1]) < 2**63:
            return state, int(match[1])
    raise ValueError('invalid ledger transition')


def _apply(states, key, event):
    current = states.get(key, (None, None))
    match = re.fullmatch(r'conflict ([0-9a-f]{64}) ([1-9][0-9]{0,18})', event)
    if not match:
        states[key] = _transition(current, event)
        return True
    previous, identifier = match[1], int(match[2])
    # Older batches may have logged both receipts before detecting reuse.
    if (previous == key or states.get(previous, (None, None))[1] != identifier
            or (current != ('pending', None) and current[1] != identifier)):
        raise ValueError('invalid receipt conflict')
    conflict = ('conflict', identifier)
    if current == states[previous] == conflict:
        return False
    states[key] = states[previous] = conflict
    return True


def _read(log, mirror):
    states = {}
    unproven = set()
    while True:
        line = log.readline(160)
        if line != mirror.readline(160):
            raise ValueError('ledger mismatch')
        if not line:
            if not states:
                raise ValueError('empty ledger')
            # Preserve the historical transition grammar while validating the
            # log. An old success without evidence retires its key, but it
            # cannot confirm a write or authorize the rest of a batch.
            for key in unproven:
                states[key] = ('unknown', None)
            return states
        match = re.fullmatch(r'([0-9a-f]{64}) (.+)\n',
                             line.decode('ascii'))
        if not match:
            raise ValueError('invalid ledger record')
        digest, event = match.groups()
        if event in ('verified', 'reconciled') and not _has_write_evidence(states.get(digest, (None, None))):
            unproven.add(digest)
        if not _apply(states, digest, event):
            raise ValueError('repeated conflict')