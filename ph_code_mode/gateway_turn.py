"""Private opt-in for the pinned gateway. No discovery, tools or grants.

Trusted bootstrap calls install(runner, interpret) after provenance.bind.
interpret(detached HumanInput) must independently recover exact intent or
explicitly return NOT_APPLICABLE. Never pass a model or proposal resolver.
"""
from contextlib import contextmanager
from dataclasses import replace
import re

from .core import require
from .provenance import HumanInput, _Bridge

NOT_APPLICABLE = object()

_RENAME = re.compile(r'rename(?![a-z])', re.IGNORECASE | re.ASCII)
_UUID = r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
_COMMAND = re.compile(rf'Rename todo tasks in ({_UUID})/([0-9]{{4}})/({_UUID})'
                      r' to "([A-Za-z0-9][A-Za-z0-9 _-]{0,62}[A-Za-z0-9])"')


def _interpret_test_rename(proof):
    """One literal lab grammar. This returns data, not authority to write."""
    from . import policy
    from .selection_dispatch import Intent

    require(type(proof) is HumanInput and type(proof.text) is str)
    if not _RENAME.match(proof.text.lstrip()):
        return NOT_APPLICABLE
    # A claimed command must never go to stock, including malformed, out-of-
    # scope and revoked commands. Do not repair or normalize any field.
    match = _COMMAND.fullmatch(proof.text)
    require(match is not None, 'rename_syntax')
    process_id, year, sprint_id, title = match.groups()
    config = policy()
    require(config.get('gateway_test_interpreter') is True, 'rename_disabled')
    scope = config['linked']
    require(type(scope) is dict and set(scope) == {'process_id', 'year', 'roadmap_sprint_id', 'limit', 'mode'})
    require(type(scope['year']) is int and 2000 <= scope['year'] <= 2100 and str(scope['year']) == year)
    require(type(scope['limit']) is int and 1 <= scope['limit'] <= 100)
    require((scope['process_id'], scope['roadmap_sprint_id']) == (process_id, sprint_id))
    return Intent(process_id, int(year), sprint_id, scope['limit'], 'todo', title)


def install(runner, interpret):
    from agent.conversation_loop import _phcm_fifo
    require(_phcm_fifo.get() is None)
    bridge = runner._phcm_input
    require(type(bridge) is _Bridge and bridge.authority.runner is runner)
    bridge.scope(bridge.authority)
    require(callable(interpret) and '_phcm_interpreter' not in vars(runner))
    runner._phcm_interpreter = interpret


@contextmanager
def _execution(bridge, event, interpret):
    from agent.conversation_loop import _phcm_fifo

    # Keep the association on the one-shot FIFO execution, never the cached agent.
    binding = first = None

    def verify(agent, task, turn, proof):
        require(_phcm_fifo.get() is choose and bridge.authority.runner._phcm_interpreter is interpret)
        require(type(proof) is HumanInput and bridge.recheck(event, proof) is proof)
        require(agent.session_id == task == agent._current_task_id == proof.session_id)
        require(agent.platform == 'telegram' and agent._parent_session_id is None)
        require(turn and agent._current_turn_id == turn)
        require(agent._persist_user_message_platform_id == proof.message_id)
        require(agent._turn_author['id'] == proof.user_id and agent._turn_author['is_bot'] is False)
        explicit = getattr(agent, '_user_id', None)
        require(explicit is None or (type(explicit) is str and explicit == proof.user_id))

    def sender(agent, task, turn):
        nonlocal binding, first
        if first is not None:
            # Only the admitted turn is opted in; later turns keep stock behaviour.
            return getattr(agent, '_user_id', None) or ''
        first = agent, turn
        require(type(bridge) is _Bridge)
        proof = bridge.take(event)
        verify(agent, task, turn, proof)
        binding = agent, turn, proof
        return proof.user_id

    def choose(agent, state, previous, mid, author, display, prelude):
        nonlocal binding
        if first is not None and (agent is not first[0] or state.turn_id != first[1]):
            return previous
        owner, turn, proof = binding
        binding = None
        require(owner is agent)
        require(previous is None and display is None and prelude is None)
        require(not agent._interrupt_requested and state.api_call_count == 0)

        def check():
            verify(agent, state.effective_task_id, turn, proof)
            require(proof.user_id == author['id'] and author['is_bot'] is False)
            require(mid == proof.message_id and state.turn_id == turn)

        check()
        decision = interpret(replace(proof))
        check()
        if decision is NOT_APPLICABLE:
            return None
        from .selection_dispatch import Intent, _intent
        from .selection_turn import _bind_fifo
        pinned = replace(_intent(event, lambda _: decision))

        def resolve(live):
            require(live is event)
            check()
            current = interpret(replace(proof))
            check()
            require(type(current) is Intent and current == pinned)
            return replace(current)

        selected = _bind_fifo(event, resolve, bridge, proof, check)

        def run(owner, live_state):
            try:
                require(owner is agent and live_state is state)
                check()
                result = selected(agent, state)
                check()
                return result
            finally:
                bridge.release(event, proof)

        return run

    choose.sender = sender
    token = _phcm_fifo.set(choose)
    try:
        yield
    finally:
        _phcm_fifo.reset(token)
