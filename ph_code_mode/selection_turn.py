"""Private opt-in for the pinned host. Not registered by plugin discovery.

Only a trusted adapter owning this agent's turn may set agent._phcm_selection
= bind(original_event, resolver). It must do so only for a claimed request;
absence means stock, while missing/ambiguous intent after binding is terminal.
The resolver must independently look up the original instruction, not parse
model input, notification text, history, candidates or policy as approval.
"""
from collections import Counter

from . import linked, ordinary, ordinary_adapter, ordinary_batch, selection_dispatch
from .core import require, strict_json


def _human(event):
    from gateway.platforms.event import MessageEvent, MessageType
    from gateway.session_context import _SESSION_TURN_EVENT
    require(type(event) is MessageEvent and _SESSION_TURN_EVENT.get() is event)
    require(event.message_type is MessageType.TEXT and event.allow_gateway_control is True)
    require(event.internal is event.inherit_channel_pin is event.voice_consult is False)
    require(event.prompt_response is event.edit_revision is event.reply_anchor_override is None)
    require(event.ledger_message_id is None and event._goal_round is None and event._goal_reply is None)


def _pairs(rows):
    request, *results = rows
    require(request['role'] == 'assistant')
    calls = request['tool_calls']
    ids = [call['id'] for call in calls]
    require(ids and len(set(ids)) == len(ids))
    require(all(row['role'] == 'tool' for row in results))
    require([row['tool_call_id'] for row in results] == ids[:len(results)])
    return calls, results


def _close(agent, messages, start, session):
    """Best effort on exceptional exits; never resend or rewrite a flushed row."""
    from agent.message_metadata import append_message
    if len(messages) == start:
        return
    try:
        calls, results = _pairs(messages[start:])
        for call in calls[len(results):]:
            append_message(messages, dict(role='tool', name='tool_call', tool_call_id=call['id'],
                                          content='{"error":"selection_incomplete","status":"unknown"}'))
        from .selection_persistence import Transcript
        Transcript(agent, session, start).flush(messages)
    except Exception:
        agent._incremental_persistence_failed = True


def _summary(rows, key, route):
    from . import change_store
    calls, results = _pairs(rows)
    require(len(calls) == len(results))
    items = []
    for call in calls:
        fn = call['function']
        require(fn['name'] == 'tool_call')
        item, = strict_json(fn['arguments'])['calls']
        require(item['name'] == linked.UP and item['arguments']['action'] == 'update')
        items.append(item)
    replies = [strict_json(row['content']) for row in results]
    statuses = [reply['status'] for reply in replies]
    require(all(s in ('verified', 'unknown', 'denied', 'approval_required', 'not_started') for s in statuses))
    # The model-facing renderer is not evidence. Check the original operation's
    # durable status as well as the scheduler's paired, closed projection.
    store = change_store()
    if len(items) == 1:
        reply, = replies
        args = items[0]['arguments']
        if statuses == ['verified']:
            op = ordinary.operation_key(key, dict(write=linked.UP, arguments=args))
            require(store.status(op) == 'verified')
            require(reply.get('verified') is True and reply.get('readback_matched_fields') == ['title'])
            require(type(reply['id']) is int and reply['id'] == args['task_id'] and 'error' not in reply)
        else:
            require(statuses[0] != 'not_started' and reply == strict_json(ordinary._incomplete(statuses[0])))
    else:
        rules = strict_json(route.snapshot.decode())['mutations']
        digest = ordinary_batch._digest
        binding = digest(['ordinary-batch-v1', key, dict(calls=items), rules])
        expected = [dict(status=s) if s == 'verified' else dict(status=s, error=s) for s in statuses]
        require(replies[-1].pop('batch_results') == expected)
        if 'batch_complete' in replies[-1]:
            require(replies[-1].pop('batch_complete') is False and statuses[-1] != 'verified')
        require(replies == expected)
        for i, status in enumerate(statuses):
            if status != 'unknown':
                require(store.status(digest([binding, i])) == (None if status == 'not_started' else status))
    counts = Counter(statuses)
    return '; '.join(f'{s}: {n}' for s, n in counts.items()), counts['verified'] != len(items)


def bind(event, resolve):
    return _bind(event, resolve)


def _bind_fifo(event, resolve, bridge, proof, proof_check=None):
    # Do not relax _human or accept a caller's flag, tuple or detached copy.
    from .provenance import _Bridge, HumanInput
    require(type(bridge) is _Bridge and type(proof) is HumanInput)

    bridge.recheck(event, proof)
    require(callable(proof_check))
    return _bind(event, resolve, (bridge, proof), proof_check)


def _bind(event, resolve, fifo=None, proof_check=None):
    def validate():
        if fifo is None:
            return _human(event)
        from .provenance import _Bridge
        bridge, proof = fifo
        require(type(bridge) is _Bridge and bridge.recheck(event, proof) is proof)

    def selected(agent, state):
        from hermes_cli.plugins import get_plugin_manager
        validate()
        require(state.turn_id == agent._current_turn_id and state.api_call_count == 0)
        require(state.current_turn_user_idx == len(state.messages) - 1 and state.messages[-1]['role'] == 'user')
        session, start = agent.session_id, len(state.messages)
        route = get_plugin_manager()._phcm_ordinary
        catalog = ordinary_adapter._snapshot_catalog((agent.valid_tool_names, agent.enabled_toolsets, agent.disabled_toolsets))
        key, current = route.bind((session, state.effective_task_id, state.turn_id), catalog)

        def checked(live):
            require(live is event)
            validate()
            intent = resolve(event)
            validate()
            return intent

        try:
            selection_dispatch.dispatch(agent, event=event, resolve=checked, task_id=state.effective_task_id,
                                        messages=state.messages, api_call_count=state.api_call_count,
                                        proof_check=proof_check)
            current()
            route.current()
            validate()
            if len(state.messages) == start:
                return 'no matches', False
            return _summary(state.messages[start:], key, route)
        except BaseException:
            _close(agent, state.messages, start, session)
            raise
    return selected
