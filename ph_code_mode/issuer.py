"""Trusted host entry only, never a tool. Import in the registered plugin namespace.

The host supplies authenticated, namespaced identities and the original session
scope, not message text or model output. lookup(scope) must independently reload
an active, unexpired approval and current permissions on every call, including
on dispatcher threads. Return None on ambiguity. The approval service stores the
canonical ordered steps, not an ephemeral ticket. Never echo a candidate plan.
"""
import hashlib
from typing import NamedTuple
import uuid

from . import authority, changes, core
from .core import require


class Scope(NamedTuple):
    principal: str
    source_event_id: str
    session_id: str
    task_id: str
    turn_id: str
    enabled_tools: tuple[str, ...]
    enabled_toolsets: tuple[str, ...]
    disabled_toolsets: tuple[str, ...]


class Grant(NamedTuple):
    scope: Scope
    steps_json: str
    signature_required: bool
    concurrency: str
    grant_id: str
    grant_version: int
    policy_version: int


def _identifier(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def decision_identity(grant):
    require(type(grant) is Grant and _identifier(grant.grant_id))
    require(all(type(v) is int and v > 0 for v in (grant.grant_version, grant.policy_version)))
    return grant.grant_id, grant.grant_version, grant.policy_version


def replay_id(scope):
    """Stable for a namespaced inbound event, never evidence of authority."""
    request_id(scope)  # validate all current bindings even on redelivery
    identity = ['phcm-replay-v1', scope.principal, scope.source_event_id]
    return hashlib.sha256(core.encode(identity)).hexdigest()[:32]


def request_id(scope):
    require(type(scope) is Scope and all(map(_identifier, scope[:5])))
    for names in scope[5:]:
        require(type(names) is tuple and all(map(_identifier, names)) and len(set(names)) == len(names))
    require({'ph_code_mode', 'tool_call'} <= set(scope.enabled_tools))
    require(scope.enabled_toolsets and set(scope.enabled_toolsets).isdisjoint(scope.disabled_toolsets))
    # Catalog enumeration order is not authority. Neither payload nor ticket ID
    # belongs here: the ledger must detect changed plans for the same event.
    identity = ['phcm-event-v1', *scope[:5], *map(sorted, scope[5:])]
    return hashlib.sha256(core.encode(identity)).hexdigest()[:32]


def _json_value(value):
    # json.dumps silently converts tuples and non-string object keys.
    if type(value) is list:
        return all(map(_json_value, value))
    if type(value) is dict:
        return all(type(k) is str and _json_value(v) for k, v in value.items())
    return value is None or type(value) in (str, bool, int, float)


def _step(change, rules):
    require(type(change) is dict and {'operation', 'after'} <= change.keys())
    write = change['operation']
    require(_identifier(write) and write in rules)
    rule = rules[write]
    kind, read = rule['kind'], rule['read']
    require(kind in ('update', 'create') and _identifier(read))
    # Restrict the adapter to ordinary CRUD methods, not arbitrary decisions.
    native = write == 'upservice_tasks'
    if native:
        require(read == write)
    else:
        prefix, server, method = write.split('__')
        require(prefix == 'mcp' and server and method == kind and read == f'mcp__{server}__get')
    new = change['after']
    require(type(new) is dict and new and 'id' not in new and all(map(_identifier, new)))
    require(set(new) <= set(rule['fields']))
    if kind == 'create':
        require(set(change) == {'operation', 'after'})
        arguments = dict(action='create', data=new) if native else new
        return dict(write=write, read=read, create=True, arguments=arguments, after=new)
    require(set(change) == {'operation', 'target', 'before', 'after'})
    target = change['target']
    require((type(target) is int and target > 0) or _identifier(target))
    old = change['before']
    require(type(old) is dict and old.keys() == new.keys())
    require(all(changes.canonical(old[k]) != changes.canonical(new[k]) for k in new))
    after = dict(new, id=target)
    arguments = dict(action='update', task_id=target, data=new) if native else after
    lookup = dict(action='get', task_id=target) if native else dict(id=target)
    return dict(write=write, read=read, arguments=arguments, lookup=lookup,
                before=dict(old, id=target), after=after)


def route(scope, field_changes, lookup):
    """Dispatch once, without fallback. Raise on invalid ingress; return host result otherwise.

    Updates: operation, target, before and after (changed fields only). Explicit
    field_precheck accepts separate reads, NOT atomic compare-and-swap. Creates:
    operation and after, create_only grant. No mixed batches or signatures.
    """
    from tools import calls
    from . import policy
    key = replay_id(scope)
    require(callable(lookup) and type(field_changes) is list and 1 <= len(field_changes) <= 64)
    config = core.strict_json(core.encode(policy(), 262144).decode())
    require(config.get('enabled') is True and type(config.get('mutations')) is dict)
    require(_json_value(field_changes))
    snapshot = core.strict_json(core.encode(field_changes, 262144).decode())
    steps = [_step(item, config['mutations']) for item in snapshot]
    creating = steps[0].get('create', False)
    require(all(step.get('create', False) == creating for step in steps))
    mode = 'create_only' if creating else 'field_precheck'
    targets = {(s['read'], changes.canonical(s['after']) if creating else s['before']['id']) for s in steps}
    require(len(targets) == len(steps))
    raw_steps = changes.canonical(steps)

    def matches(grant):
        return (type(grant) is Grant and type(grant.scope) is Scope and grant.scope == scope
                and grant.signature_required is False and type(grant.concurrency) is str and grant.concurrency == mode
                and type(grant.steps_json) is str and grant.steps_json == raw_steps)

    initial = lookup(scope)
    require(matches(initial))
    identity = decision_identity(initial)

    def authorized():
        grant = lookup(scope)
        return matches(grant) and decision_identity(grant) == identity

    # Keep the event and operation keys stable across redelivery. A separate
    # immutable ledger slot pins the decision before apply can claim any step.
    from . import change_store
    from .ledger import PlanConflict
    digest = hashlib.sha256(core.encode(['phcm-grant-v2', key, *identity], 262144)).hexdigest()
    from .route_admission import _key
    slot = 'grant:' + key
    store = change_store()
    try:
        with store.batch(key):
            # Never adopt an existing unversioned plan under today's grant.
            if (store.status(_key('request', slot)) is None
                    and store.status(_key('request', key)) is not None):
                raise PlanConflict('missing grant binding')
            store.bind_plan(slot, [digest])
    except PlanConflict:
        return dict(error='plan_conflict', complete=False, dispatched=False)
    except BlockingIOError:
        return dict(error='busy', complete=False, dispatched=False)

    ticket = dict(id=uuid.uuid4().hex, request_id=key, steps=steps,
                  session_id=scope.session_id, task_id=scope.task_id, turn_id=scope.turn_id)
    with authority.bind(ticket, config, authorized):
        raw = calls.handle_function_call('ph_code_mode', dict(op='apply', query=ticket['id']),
            session_id=scope.session_id, task_id=scope.task_id, turn_id=scope.turn_id,
            enabled_tools=list(scope.enabled_tools), enabled_toolsets=list(scope.enabled_toolsets),
            disabled_toolsets=list(scope.disabled_toolsets), tool_call_id='phcm_' + uuid.uuid4().hex)
    return core.strict_json(raw)
