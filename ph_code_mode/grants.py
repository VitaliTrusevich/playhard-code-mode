"""Private host callback, not a tool. One UTF-8 JSON document per half-stream.

The independent service authenticates the client UID and binds its registered
canonical profile to the exact event and catalog. It must recheck permissions,
revocation and unique existing approval on every lookup, never issue from input.
"""
import json
import os
from pathlib import Path
import socket
import stat
import struct
import time

from hermes_constants import get_hermes_home

from . import changes, core, issuer
from .core import require

_RUN = Path('/run/playhard-code-mode')
_ADMIN_UID = 0
_LIMIT = 262144
_TIMEOUT = 0.5


def _peer_uid(conn):
    credentials = struct.Struct('iII')
    raw = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, credentials.size)
    return credentials.unpack(raw)[1]


def _exchange(path, payload, deadline):
    for directory in (_RUN.parent, _RUN):
        meta = directory.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == _ADMIN_UID and not meta.st_mode & 0o022)
    meta = path.lstat()
    require(stat.S_ISSOCK(meta.st_mode) and meta.st_uid == _ADMIN_UID and meta.st_nlink == 1
            and meta.st_gid == os.getegid() and stat.S_IMODE(meta.st_mode) == 0o660)
    require(hasattr(socket, 'SO_PEERCRED'))
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        def arm():
            remaining = deadline - time.monotonic()
            require(remaining > 0)
            conn.settimeout(remaining)

        arm()
        conn.connect(str(path))
        require(_peer_uid(conn) == _ADMIN_UID)
        arm()
        conn.sendall(payload)
        conn.shutdown(socket.SHUT_WR)
        data = bytearray()
        while True:
            arm()
            chunk = conn.recv(min(65536, _LIMIT + 1 - len(data)))
            if not chunk:
                return core.strict_json(data.decode('utf-8'))
            data.extend(chunk)
            require(len(data) <= _LIMIT)


def _steps(items, mode):
    # Validate envelope and batch uniqueness here. issuer.route separately
    # requires byte-exact canonical equality with its policy-derived steps.
    require(type(items) is list and 1 <= len(items) <= 64)
    require(mode in ('create_only', 'field_precheck'))
    creating = mode == 'create_only'
    targets = set()
    for step in items:
        require(type(step) is dict and type(step['after']) is dict)
        write, read = step['write'], step['read']
        change = dict(operation=write, after=step['after'].copy())
        if creating:
            target = changes.canonical(step['after'])
        else:
            require(type(step['before']) is dict)
            target = change['after'].pop('id')
            before = step['before'].copy()
            before.pop('id')
            change.update(target=target, before=before)
        # Round-trip the wire shape through the same CRUD codec, not a
        # second authorization policy. Only issuer.route loads actual rules.
        shape = dict(kind='create' if creating else 'update', read=read, fields=list(change['after']))
        require(changes.canonical(issuer._step(change, {write: shape})) == changes.canonical(step))
        targets.add((read, target))
    require(len(targets) == len(items))
    return changes.canonical(items)


def lookup(scope: issuer.Scope) -> issuer.Grant | None:
    """Fresh independent grant or denial. No cached or alternate route."""
    try:
        deadline = time.monotonic() + _TIMEOUT
        issuer.request_id(scope)
        uid = os.geteuid()
        require(uid != 0 and uid == os.getuid())
        home = get_hermes_home().resolve(strict=True)
        meta = home.lstat()
        require(stat.S_ISDIR(meta.st_mode) and meta.st_uid == uid and not meta.st_mode & 0o022)
        request = dict(protocol='phcm-lookup-v2', home=str(home), scope=scope._asdict())
        payload = core.encode(request)
        reply = _exchange(_RUN / f'{uid}.sock', payload, deadline)
        require(type(reply) is dict and reply.keys() == request.keys() | {
            'approved', 'permissions_current', 'ambiguous', 'signature_required',
            'expires_at', 'concurrency', 'steps', 'grant_id', 'grant_version', 'policy_version'})
        # Reject unpaired surrogates, non-finite numbers and float overflow.
        json.dumps(reply, ensure_ascii=False, allow_nan=False).encode('utf-8')
        require({k: reply[k] for k in request} == core.strict_json(payload.decode('ascii')))
        require(reply['approved'] is True and reply['permissions_current'] is True)
        require(reply['ambiguous'] is False and reply['signature_required'] is False)
        steps = _steps(reply['steps'], reply['concurrency'])
        require(get_hermes_home().resolve(strict=True) == home)
        expires = reply['expires_at']
        now = time.time()
        require(type(expires) is int and now < expires <= now + 120 and time.monotonic() < deadline)
        grant = issuer.Grant(scope, steps, False, reply['concurrency'],
                             reply['grant_id'], reply['grant_version'], reply['policy_version'])
        issuer.decision_identity(grant)
        return grant
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, OverflowError, struct.error):
        return None
