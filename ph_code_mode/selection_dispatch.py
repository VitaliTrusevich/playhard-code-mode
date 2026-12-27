"""Private host dispatch for one linked sprint title change. Never register as a tool."""
from dataclasses import dataclass, asdict
from functools import partial
from hashlib import sha256
from types import SimpleNamespace
import uuid

from . import core, linked, ordinary_adapter as adapter, selection
from .core import require


@dataclass(frozen=True, slots=True)
class Intent:
    process_id: str
    year: int
    roadmap_sprint_id: str
    limit: int
    status: str
    title: str


def _intent(event, resolve):
    intent = resolve(event)
    require(type(intent) is Intent)
    require(type(intent.year) is type(intent.limit) is int and all(type(v) is str for v in
            (intent.process_id, intent.roadmap_sprint_id, intent.status, intent.title)))
    return intent


def _read_linked(agent, task_id):
    from agent import tool_executor as ex
    from tools import calls

    # Turn setup has already installed the live tool surface and IDs. There
    # is no model request ID yet and no executor frame for this internal call.
    # Reuse the executor's resolver, but bind only this fixed linked wrapper
    # invocation (including its unique call ID), not the turn or scheduler.
    ref = ex._ToolCallRef('ph_code_mode', {'op': 'linked'}, task_id, uuid.uuid4().hex, [])
    resolve = partial(ex._phcm_executor_read_catalog, agent, ref)
    scope, _ = resolve()
    with calls.phcm_bind_read_catalog(resolve):
        return calls.handle_function_call(ref.name, ref.args, **scope)


def _plan(read_linked, intent, check):
    # The wrapper itself is outside the broker's inner read guards. Check both
    # actual handler projections against the plan, not just middleware replies.
    from tools import calls
    projections = []

    def observe(name, args, proceed):
        require(name == 'ph_code_mode' and args == {'op': 'linked'} and len(projections) < 2)
        check(reading=True)
        raw = proceed()
        projections.append(core.strict_json(raw)['value'])
        return raw

    spec = asdict(intent)
    status, title = spec.pop('status'), spec.pop('title')
    with calls.phcm_observe(observe):
        items = selection.plan(read_linked, linked_scope=spec, status=status, title=title)
    require(len(projections) == 2 and core.encode(projections[0]) == core.encode(projections[1]))
    rows = projections[0]
    require(rows['basis'] == ['direct'] * len(rows['ids']))
    expected = [dict(name=linked.UP, arguments=dict(action='update', task_id=i, data=dict(title=title)))
                for i, current in zip(rows['ids'], rows['statuses'], strict=True) if current == status]
    require(core.encode(expected) == core.encode(items))
    return items, core.encode(rows)


def dispatch(agent, *, event, resolve, task_id, messages, api_call_count=0, proof_check=None):
    """Host-only, synchronous, instead of a model round, never inside a tool.

    resolve(live_event) must independently retrieve unambiguous original user
    intent or return None. Never pass model arguments, message-derived approval,
    candidate calls or a grant. No fallback/retry on exception. The host owns
    the turn and messages until return; stock results append directly to them.
    """
    from agent import tool_executor as ex
    from agent.message_metadata import append_message
    from agent.tool_attempts import record_tool_attempts
    from agent.tool_call_batches import expand_local_tool_batches
    from agent.transports.types import ToolCall
    from gateway.session_context import _SESSION_TURN_EVENT
    from hermes_cli.plugins import get_plugin_manager
    from run_agent import AIAgent
    from tools import calls
    from . import change_store, policy, route_admission

    def identity():
        ids = ex.tool_hook_ids(agent, task_id, None)
        del ids['tool_call_id']
        return ids, adapter._snapshot_catalog((agent.valid_tool_names, agent.enabled_toolsets, agent.disabled_toolsets))

    ids, catalog = identity()
    route = getattr(get_plugin_manager(), '_phcm_ordinary', None)
    require(type(route) is adapter.Route and linked.UP in route.names)
    key, current = route.bind((ids['session_id'], task_id, ids['turn_id']), catalog)

    def check(reading=False, *, continuation=None):
        require(event is not None and _SESSION_TURN_EVENT.get() is event and identity() == (ids, catalog))
        require(not agent._interrupt_requested and not getattr(agent, '_incremental_persistence_failed', False))
        require(calls._phcm_active.get() is None)
        if continuation is None:
            require(not getattr(agent, '_executing_tools', False) and (reading or not calls._phcm_nested.get()))
            require(adapter._current.get() is adapter._child.get() is None)
        else:
            binding = adapter._current.get()
            require(calls._phcm_nested.get() and binding is not None and binding['route'] is route)
            require(binding['call_id'] == continuation and binding['ids'] == ids and binding['catalog'] == catalog)
        require(get_plugin_manager()._phcm_ordinary is route and core.encode(policy(), 262144) == route.snapshot)
        route.current()
        current()
        if reading and proof_check is not None:
            # Last veto before either linked handler, including write refreshes.
            proof_check()

    check()
    store = change_store()
    first = route_admission.select(store, key)
    intent = _intent(event, resolve)
    read_linked = partial(_read_linked, agent, task_id)
    items, snapshot = _plan(read_linked, intent, check)
    planned = core.encode(items)

    def refresh(call_id):
        def live(reading=False):
            check(reading, continuation=call_id)
        live()
        require(_intent(event, resolve) == intent)
        now, projection = _plan(read_linked, intent, live)
        require(projection == snapshot and core.encode(now) == planned)
        require(_intent(event, resolve) == intent)
        live()

    check()
    require(_intent(event, resolve) == intent)
    # Bind even a no-match to prevent a later delivery widening the selection.
    digest = sha256(core.encode([asdict(intent), items])).hexdigest()
    route_admission.bind_selection(store, key, first, digest, items, route)
    if not items:
        return
    request = dict(calls=items)
    require(route.protected(request))
    envelope = ToolCall(uuid.uuid4().hex, 'tool_call', core.encode(request).decode())
    from .selection_freshness import pinned, scoped
    with pinned(route):
        children = AIAgent._deduplicate_tool_calls(expand_local_tool_batches([envelope]))
    require(len(children) == len(items) == len({c.id for c in children}))
    for child, item in zip(children, items):
        require(child.name == 'tool_call' and core.encode(core.strict_json(child.arguments)) == core.encode(dict(calls=[item])))
        require(len(items) == 1 or callable(getattr(child, '_phcm_batch', None)))
    check()

    from .selection_persistence import Transcript
    transcript = Transcript(agent, ids['session_id'], len(messages))

    def flush():
        transcript.flush(messages)

    row = append_message(messages, dict(role='assistant', content=None, tool_calls=[
        dict(type='function', id=c.id, function=dict(name=c.name, arguments=c.arguments)) for c in children]))
    flush()
    try:
        require(_intent(event, resolve) == intent)
        check()
    except BaseException:
        # The assistant request is durable but the scheduler has not started.
        # Do not imply anything about a prior delivery of this event.
        for child in children:
            append_message(messages, dict(role='tool', name=child.name, tool_call_id=child.id,
                                          content='{"error":"selection_revoked","status":"unknown"}'))
        flush()
        raise
    with record_tool_attempts(agent, row), transcript.tracking(messages, refresh) as checked_refresh:
        with (pinned(route), scoped(children, items, checked_refresh, proof_check),
              route_admission.handoff(key, children, request, first)):
            AIAgent._execute_tool_calls(agent, SimpleNamespace(tool_calls=children), messages, task_id, api_call_count)
    require(not getattr(agent, '_incremental_persistence_failed', False), 'persistence')
