"""Observe an existing stock dispatch; never issue a grant or redispatch.

The host owns tool admission, schemas, field policy, caller identity, approvals,
and binding proceed to the same detached payload. A separate pre-read isn't
an atomic service-side version check. Reconciliation proves state, not cause.
Only an identical singleton plan may replay. A lost create receipt or an
unacknowledged update needs manual investigation. Project refusals without
releasing claims: approval should precede this hook.
"""
from contextlib import contextmanager
import hashlib
import re
import uuid

from . import core, journal
from .core import require


def operation_key(request_id, step):
    from .changes import canonical
    identity = [request_id, step['write'], step['arguments']]
    return hashlib.sha256(canonical(identity).encode()).hexdigest()


def observe_contract(request_id, store, name, args, rules, fresh, validate, readback, proceed):
    """Use the same policy-bound ledger and verification for a singleton.

    Unlike legacy _snapshot, this can replay a verified update without
    reconstructing the original pre-image or accepting a different contract.
    """
    from . import ordinary_batch
    from .changes import canonical
    item = dict(name=name, arguments=args)
    operation = operation_key(request_id, dict(write=name, arguments=args))
    event = dict(run=uuid.uuid4().hex, step=1, operation=operation)

    @contextmanager
    def invoke(tool, call):
        record = dict(event, tool=tool, status='failed')
        journal.record(record, 'intent')
        try:
            fresh()
            result = call()
            record['status'] = 'ok'
            # Keep the write audit open through durable ACK, never through GET.
            yield result
        finally:
            journal.record(record, 'outcome')

    def audited_read(tool, lookup):
        with invoke(tool, lambda: readback(tool, lookup)) as result:
            return result

    def audit(i, status):
        journal.record(dict(event, tool=name, status=status), 'verification')

    out = ordinary_batch.run(request_id, store, dict(calls=[item]), rules, fresh=fresh,
        validate=validate, readback=audited_read,
        dispatch_scope=lambda i: invoke(name, proceed), audit=audit)
    if out['complete']:
        return canonical(out['results'][0])
    status = out['results'][0]['status']
    if status == 'verified':
        status = 'unknown'
    return _incomplete(status)


def _incomplete(status):
    from .changes import canonical
    result = dict(status=status, complete=False, error=status)
    if status == 'approval_required':
        result['requires_approval'] = True
    return canonical(result)


def _validate(step, name, args):
    from .changes import canonical
    from .issuer import _json_value
    require(_json_value(step) and _json_value(args))
    core.encode(args, 4096)
    require(type(name) is str and name == step['write'])
    require(canonical(args) == canonical(step['arguments']))
    native = name == 'upservice_tasks'
    creating = step.get('create') is True
    if native:
        require(step['read'] == name)
    else:
        kind = 'create' if creating else 'update'
        match = re.fullmatch(r'mcp__([a-zA-Z0-9_-]+)__' + kind, name)
        require(match and step['read'] == f'mcp__{match[1]}__get')
    if creating:
        require(set(step) == {'write', 'arguments', 'read', 'create', 'after'})
        fields = step['after']
        require(type(fields) is dict and fields and 'id' not in fields)
        expected = dict(action='create', data=fields) if native else fields
        require(canonical(args) == canonical(expected))
        return core.strict_json(canonical(step))
    require(set(step) == {'write', 'arguments', 'read', 'lookup', 'before', 'after'})
    before, after = step['before'], step['after']
    require(type(before) is dict and type(after) is dict and before.keys() == after.keys())
    target = before['id']
    require(type(target) in (str, int) and target and canonical(target) == canonical(after['id']))
    require(canonical(before) != canonical(after))
    fields = {k:v for k,v in after.items() if k != 'id'}
    expected = dict(action='update', task_id=target, data=fields) if native else after
    lookup = dict(action='get', task_id=target) if native else dict(id=target)
    require(canonical(step['lookup']) == canonical(lookup))
    require(canonical(args) == canonical(expected))
    return core.strict_json(canonical(step))


def observe(request_id, store, step, fresh, readback, name, detached_args, proceed):
    from .changes import _ack_update, _create_record, _plan_key, canonical, clean, matches_readback
    from .ledger import PlanConflict, REFUSALS
    from .ordinary_batch import _reply
    entered = False
    run = uuid.uuid4().hex
    seq = 0
    status = 'failed'
    owned = False
    native = name == 'upservice_tasks'

    def invoke(tool, call):
        nonlocal seq
        seq += 1
        event = dict(run=run, step=seq, tool=tool, operation=key, status='failed')
        journal.record(event, 'intent')
        try:
            fresh()
            obj = clean(call())
            fresh()
            event['status'] = 'ok'
            return obj
        finally:
            journal.record(event, 'outcome')

    def verify(expected, lookup, *, after_write=False):
        obj = invoke(step['read'], lambda: readback(step['read'], lookup.copy()))
        require(matches_readback(step['read'], obj, expected, after_write=after_write))

    def send():
        nonlocal owned, status, identifier
        _validate(step, name, detached_args)
        status = 'unknown'
        require(store.claim(key) is True)
        owned = True
        fresh()
        _validate(step, name, detached_args)
        raw = proceed()
        reply = _reply(raw, native, creating)
        if reply in REFUSALS:
            owned = False  # A failed durable finish must not trigger a second finish.
            store.finish(key, reply)
            status = reply
            raise ValueError('refusal')
        result = reply.get('result', reply)
        require(type(result) is dict and result)
        if creating:
            identifier = _create_record(result, native)['id']
            store.receipt(key, identifier)
            if native:
                require(clean(result).get('verified') is True)
        else:
            _ack_update(reply, native, step['after']['id'], store, key)
        return reply

    def audit(outcome):
        journal.record(dict(run=run, step=seq, tool=name, operation=key, status=outcome), 'verification')

    try:
        step = _validate(step, name, detached_args)
        creating = step.get('create') is True
        key = operation_key(request_id, step)
        status = 'unknown'
        with store.batch(request_id):
            entered = True
            old = _plan_key(request_id, step)
            require(store.entry(old)[0] is None)
            # A single readback cannot establish the integrity of a batch.
            try:
                store.bind_plan(request_id, [old])
            except PlanConflict:
                return canonical(dict(status='unknown', error='plan_conflict', complete=False, dispatched=False))
            state, identifier = store.entry(key)
            try:
                if state in REFUSALS:
                    status = state
                    raise ValueError('refusal')
                if state is None:
                    status = 'failed'
                    if not creating:
                        verify(step['before'], step['lookup'])
                    invoke(name, send)
                if creating:
                    require(type(identifier) is int and 0 < identifier < 2**63)
                    lookup = dict(action='get', task_id=identifier) if native else dict(id=identifier)
                    verify(dict(step['after'], id=identifier), lookup, after_write=True)
                else:
                    if state not in (None, 'verified'):
                        require(store._can_reconcile_update(key))
                    verify(step['after'], step['lookup'], after_write=True)
                if owned:
                    owned = False
                    store.finish(key, 'verified')
                elif state != 'verified':
                    store.reconcile(key)
                audit('verified')
                status = 'verified'
            except Exception:
                try:
                    audit(status)
                finally:
                    if owned:
                        store.finish(key, 'unknown')
    except BlockingIOError:
        if not entered:
            status = 'busy'
    except Exception:
        pass  # A pending claim also blocks replay. Never expose handler data.
    if status in REFUSALS:
        return _incomplete(status)
    if status == 'verified' and creating:
        return canonical(dict(status=status, id=identifier))
    return canonical(dict(status=status))
