"""Exact host-issued plan only. No worker access to mutation arguments."""
from datetime import datetime
import hashlib
import json
import re
import uuid

from . import bridge, core, journal
from .core import require


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(',', ':'))


_UPSERVICE_DATETIME = re.compile(
    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}'
    r'(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])'
)


def _same_upservice_instant(actual, expected):
    for value in (actual, expected):
        if (type(value) is not str or not _UPSERVICE_DATETIME.fullmatch(value)
                or value.endswith('-00:00')):
            return False
    try:
        actual_time = datetime.fromisoformat(actual.replace('Z', '+00:00'))
        expected_time = datetime.fromisoformat(expected.replace('Z', '+00:00'))
        return actual_time == expected_time
    except ValueError:
        return False


def matches_readback(name, record, expected, *, after_write=False):
    """Compare post-write Upservice scheduling fields by instant."""
    for field, value in expected.items():
        if field not in record:
            return False
        current = record[field]
        if canonical(current) == canonical(value):
            continue
        if (not after_write or name != 'upservice_tasks' or field not in ('date_start', 'date_end')
                or not _same_upservice_instant(current, value)):
            return False
    return True


def validate(name, args, scope, writing):
    from tools import schemas, deferral
    from tools.mcp import policy, schema
    require(type(args) is dict)
    core.encode(args, 4096)
    defs = schemas.get_tool_definitions(**scope, quiet_mode=True, skip_tool_search_assembly=True)
    require(name in deferral.scoped_deferrable_names(defs))
    items = [d.get('function', d) for d in defs]
    item, = [d for d in items if d.get('name') == name]
    spec = item['parameters']
    require(type(spec) is dict and spec.get('type') == 'object')
    require(not any(k in core.encode(spec, 65536) for k in (b'"$ref"', b'"$dynamicRef"', b'"$recursiveRef"')))
    require(core.Validator(spec).is_valid(args))
    if name == 'upservice_tasks':
        require(args.get('action') in (('update', 'create') if writing else ('get',)))
        return
    require(re.fullmatch(r'mcp__[a-zA-Z0-9_-]+__[a-zA-Z0-9_-]+', name))
    if not writing:
        require(bridge.admitted(name))
        return
    store = policy._store
    server = store.tool_server_names[name]
    key = policy._resolve_server_key(server)
    with store.lock:
        require(store.tool_server_names.get(name) == server)
        hints = dict(store.tool_read_only_hints[key])
    raw, = [k for k in hints if schema.mcp_prefixed_tool_name(server,k) == name]
    require(hints[raw] is False and not policy._untrusted(server))


def clean(obj):
    require(type(obj) is dict)
    require(not obj.get('denied') and obj.get('verified', True) is True)
    require(obj.get('status') not in ('denied', 'approval_required', 'failed', 'pending', 'error', 'unknown', 'cancelled'))
    for key in ('success', 'complete', 'ok'):
        require(obj.get(key, True) is True)
    require(not any(obj.get(k) for k in ('error','errors','isError','truncated','partial',
                                         'mismatches','unverified_fields','pending','requires_approval')))
    return obj


def response_layers(reply):
    """Only inspect protocol envelopes, not arbitrary business fields."""
    pending = [(reply, 0)]
    while pending:
        obj, depth = pending.pop()
        require(depth <= 12 and type(obj) is dict)
        yield obj
        for field in ('result', 'data', 'structuredContent'):
            if field in obj:
                pending.append((obj[field], depth + 1))


def check_write_reply(reply, native_create):
    for layer in response_layers(reply):
        if native_create and layer is reply.get('result'):
            # Keep the native receipt even when its own readback failed.
            clean({k:v for k,v in layer.items() if k not in ('verified', 'mismatches', 'unverified_fields')})
        else:
            clean(layer)


def _create_record(result, native):
    if not native:
        return clean(result)
    # A native write may have an assigned ID despite incomplete readback.
    # Only defer verification fields, never a denial or transport failure.
    clean({k: v for k, v in result.items() if k not in ('verified', 'mismatches', 'unverified_fields')})
    return clean(result['data'])


def _ack_update(reply, native, target, store, key):
    result = clean(reply.get('result', reply))
    require(result)
    if native:
        require('result' in reply and result.get('verified') is True)
        if 'data' in result:
            require(canonical(clean(result['data'])['id']) == canonical(target))
    if 'id' in result:
        require(canonical(result['id']) == canonical(target))
    else:
        require(any(obj.get(k) is True for obj in (reply, result) for k in ('success', 'verified', 'ok')))
    store._ack_update(key)


def _plan_key(request_id, step):
    return hashlib.sha256(canonical([request_id, step]).encode()).hexdigest()


def apply(ticket, ctx, fresh, store):
    from .ledger import PlanConflict
    entered = False
    try:
        with store.batch(ticket['request_id']) as lock:
            entered = True
            return _apply(ticket, ctx, fresh, store, lock)
    except BlockingIOError:
        if entered:
            raise
        return dict(error='busy', complete=False, dispatched=False)
    except PlanConflict:
        return dict(error='plan_conflict', complete=False, dispatched=False)


def _apply(ticket, ctx, fresh, store, lock):
    from tools import calls
    require(re.fullmatch('[a-f0-9]{32}', ticket['id']))
    for k in ('session_id','task_id','turn_id'):
        require(type(ticket[k]) is str and ticket[k] and ctx[k] == ticket[k])
    scope = {k:list(ctx[k]) for k in ('enabled_toolsets','disabled_toolsets')}
    require(scope['enabled_toolsets'])
    ids = {k:ctx.get(k) for k in ('session_id','task_id','turn_id','conversation_id','api_request_id')}
    steps = ticket['steps']
    require(type(steps) is list and 1 <= len(steps) <= 64)
    require(re.fullmatch('[a-f0-9]{32}', ticket['request_id']))
    from .ordinary import operation_key
    plan_keys = [_plan_key(ticket['request_id'], s) for s in steps]
    keys = [operation_key(ticket['request_id'], s) for s in steps]
    require(len(set(keys)) == len(keys))
    states = ['not_started'] * len(steps)
    run = uuid.uuid4().hex
    seq = 0

    def send(name, payload):
        # A caller timeout does not terminate the dispatch thread. Keep
        # the same open-file description locked until the handler exits.
        import os
        with os.fdopen(os.dup(lock.fileno()), 'rb'):
            return dispatch(name, payload)

    def dispatch(name, payload):
        args, writing = payload
        validate(name, args, scope, writing)
        fresh()
        core.check_dispatch_deadline()
        def recheck():
            validate(name, args, scope, writing)
            fresh()
            core.check_dispatch_deadline()

        with calls.phcm_guard(name, args, recheck) as guard:
            return guard.verify(calls.handle_function_call('tool_call', {'calls':[dict(name=name, arguments=args)]},
                                **scope, **ids, tool_call_id='phcm_' + uuid.uuid4().hex))

    broker = core.Broker(None, {}, send, None)

    def invoke(name, args, key, writing=False, create=False):
        nonlocal seq
        seq += 1
        event = dict(run=run, step=seq, tool=name, operation=key, status='failed')
        journal.record(event, 'intent')
        try:
            raw = broker._dispatch(name, (core.strict_json(canonical(args)), writing))
            require(type(raw) is str and len(raw.encode()) <= 262144)
            result = clean(core.strict_json(raw))
            if writing:
                check_write_reply(result, create and name == 'upservice_tasks')
            if name == 'upservice_tasks':
                require(result.get('success') is True)
            event['status'] = 'ok'  # transport only; readback has its own outcome
            if create:
                obj = _create_record(result['result'], name == 'upservice_tasks')
                # Save the exact server ID before a policy or audit failure can lose it.
                try:
                    store.receipt(key, obj['id'])
                finally:
                    check_receipt(keys.index(key), obj['id'])
            if writing and not create:
                native = name == 'upservice_tasks'
                _ack_update(result, native, args['task_id' if native else 'id'], store, key)
            elif create and name == 'upservice_tasks':
                require(clean(result['result']).get('verified') is True)
            fresh()
            return obj['id'] if create else result
        finally:
            journal.record(event, 'outcome')

    def verify(s, phase, key):
        record = clean(invoke(s['read'], s['lookup'], key)['result'])
        require(matches_readback(s['read'], record, s[phase], after_write=phase == 'after'))

    def lookup_for(s, identifier):
        if s['read'] == 'upservice_tasks':
            return dict(action='get', task_id=identifier)
        return dict(id=identifier)

    created = {}
    receipts = {}
    failure = {}

    def check_receipt(i, identifier):
        require(type(identifier) is int and 0 < identifier < 2**63)
        target = (steps[i]['read'], identifier)
        previous = receipts.setdefault(target, i)
        if previous != i:
            states[previous] = states[i] = 'unknown'
            created.pop(str(previous), None)
            failure['error'] = 'duplicate_receipt'
            for index in (previous, i):
                journal.record(dict(run=run, step=seq, tool=steps[index]['write'],
                                    operation=keys[index], status='unknown'), 'verification')
            raise ValueError('duplicate_receipt')

    def confirm(i, s, state, identifier):
        key = keys[i]
        status = 'unknown'
        try:
            if state is None:  # only reached after a successful durable claim
                response = invoke(s['write'], s['arguments'], key, writing=True, create=s.get('create', False))
                if s.get('create'):
                    identifier = response
            if s.get('create'):
                require(type(identifier) is int and 0 < identifier < 2**63)
                s = dict(s, lookup=lookup_for(s, identifier), after=dict(s['after'], id=identifier))
            elif state not in (None, 'verified'):
                require(store._can_reconcile_update(key))
            verify(s, 'after', key)
            if state is None:
                store.finish(key, 'verified')
            elif state != 'verified':
                store.reconcile(key)
            status = 'verified'
        finally:
            journal.record(dict(run=run, step=seq, tool=s['write'], operation=key,
                                status=status), 'verification')
        states[i] = 'verified'
        if s.get('create'):
            created[str(i)] = identifier

    targets = set()
    for s in steps:
        if s.get('create') is True:
            require(set(s) == {'write','read','create','arguments','after'})
            native = s['write'] == 'upservice_tasks'
            require(s['read'] == s['write'] if native else s['read'].split('__')[1] == s['write'].split('__')[1])
            fields = s['after']
            require(type(fields) is dict and fields and 'id' not in fields)
            expected = dict(action='create', data=fields) if native else fields
            require(canonical(s['arguments']) == canonical(expected))
            identity = (s['write'],canonical(expected))
            require(identity not in targets)
            targets.add(identity)
            validate(s['write'],s['arguments'],scope,True)
            validate(s['read'],lookup_for(s,1),scope,False)
            continue
        require(set(s) == {'write','arguments','read','lookup','before','after'})
        require(type(s['before']) is dict and type(s['after']) is dict)
        target = s['before']['id']
        require(type(target) in (str,int) and target and canonical(target) == canonical(s['after']['id']))
        require(set(s['before']) == set(s['after']) and canonical(s['before']) != canonical(s['after']))
        native = s['write'] == 'upservice_tasks'
        require(s['read'] == s['write'] if native else s['read'].split('__')[1] == s['write'].split('__')[1])
        fields = {k:v for k,v in s['after'].items() if k != 'id'}
        expected = dict(action='update', task_id=target, data=fields) if native else s['after']
        lookup = dict(action='get', task_id=target) if native else dict(id=target)
        require(canonical(s['arguments']) == canonical(expected))
        require(canonical(s['lookup']) == canonical(lookup))
        require((s['read'],target) not in targets)
        targets.add((s['read'],target))
        validate(s['write'],s['arguments'],scope,True)
        validate(s['read'],s['lookup'],scope,False)

    def result():
        return dict(run=run, created=created, states=states, complete=all(x == 'verified' for x in states), **failure)

    # Bind the exact order before reconciliation, preflight or dispatch.
    fresh()
    from .route_admission import bind_route
    bind_route(store, ticket['request_id'], 'managed-route', plan_keys)
    # Never reissue a pre-migration claim under a new operation identity.
    require(all(store.entry(old)[0] is None for old in plan_keys))
    entries = [store.entry(key) for key in keys]
    for i, (state, identifier) in enumerate(entries):
        if state is not None:
            states[i] = 'unknown'
    try:
        for i, (_, identifier) in enumerate(entries):
            if identifier is not None:
                check_receipt(i, identifier)
    except Exception:
        return result()
    for i, s in enumerate(steps):
        state, identifier = entries[i]
        if state is None:
            continue
        try:
            fresh()
            confirm(i, s, state, identifier)
        except Exception:
            return result()
    def preflight(i, s):
        try:
            if 'before' in s:
                verify(s, 'before', keys[i])
            fresh()
            return True
        except Exception:
            # Only a failure strictly before claim is known not to have sent.
            states[i] = 'failed'
            try:
                journal.record(dict(run=run, step=seq, tool=s['write'], operation=keys[i],
                                    status='failed'), 'verification')
            except Exception:
                failure['error'] = 'audit_failed'
            return False

    for i, s in enumerate(steps):
        if states[i] == 'not_started' and not preflight(i, s):
            return result()
    for i,s in enumerate(steps):
        if states[i] != 'not_started':
            continue
        if not preflight(i, s):
            break
        states[i] = 'unknown'
        try:
            if store.claim(keys[i]) is not True:
                break  # concurrent owner; never finish another caller's claim
        except Exception:
            failure['error'] = 'claim_uncertain'
            break
        try:
            confirm(i, s, None, None)
        except Exception:
            if states[i] == 'unknown':
                try:
                    store.finish(keys[i],'unknown')
                except Exception:
                    pass  # pending also prevents replay
            break
    return result()
