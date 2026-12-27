"""Per-request host authority. Not registered as a tool or exported to the worker."""
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event
import re
import time

from .core import encode, require, strict_json


_grant = ContextVar('phcm_grant', default=None)


@contextmanager
def bind(plan, policy, authorized):
    """Trusted host entry only. The callback must recheck the original approval."""
    require(_grant.get() is None and callable(authorized))
    revoked = Event()
    token = _grant.set((encode(plan, 262144), encode(policy, 262144), authorized,
                        revoked, time.monotonic() + 120))
    try:
        yield
    finally:
        revoked.set()
        _grant.reset(token)


def resolve(policy):
    grant = _grant.get()
    require(grant is not None and 'change' not in policy)
    raw, snapshot, authorized, revoked, expires = grant
    require(encode(policy, 262144) == snapshot and policy['enabled'] is True)
    ticket = strict_json(raw.decode())
    require(re.fullmatch('[a-f0-9]{32}', ticket['request_id']))
    for step in ticket['steps']:
        rule = policy['mutations'][step['write']]
        kind = 'create' if step.get('create') is True else 'update'
        require(set(rule) == {'kind','read','fields'})
        require(rule['kind'] == kind and rule['read'] == step['read'])
        require(type(rule['fields']) is list and 'id' not in rule['fields'])
        fields = set(step['after']) - {'id'}
        require(fields and fields.issubset(rule['fields']))

    def check():
        require(_grant.get() is grant and not revoked.is_set())
        require(authorized() is True and time.monotonic() < expires and not revoked.is_set())

    check()
    return ticket, check