"""Selection-only durability checks for the pinned, turn-owned scheduler."""
from contextlib import contextmanager
from time import time

from .core import encode, require, strict_json


@contextmanager
def _checked(agent):
    try:
        yield
    except BaseException:
        agent._incremental_persistence_failed = True
        raise


class Transcript:
    def __init__(self, agent, session, start):
        self.agent, self.session, self.start = agent, session, start
        self.store = getattr(agent, 'persistence', None)
        self.holder = getattr(agent, '_active_session_turn_lease_holder', None)
        self.flushed = ()

    def active(self):
        from agent.agent_init_session import agent_interface, stand_in_interface
        a = self.agent
        require(not getattr(a, '_incremental_persistence_failed', False) and not getattr(a, '_persist_disabled', False))
        require(a.session_id == self.session and self.store is not None and agent_interface(a) is self.store)
        require(a._session_db is self.store or stand_in_interface(a._session_db) is self.store)
        require(type(self.holder) is str and self.holder and a._active_session_turn_lease_holder == self.holder)
        expiry = self.store.coordination.turn_lease_expires_at(session_id=self.session, holder=self.holder)
        require(type(expiry) in (float, int) and expiry > time())

    def verify(self, messages, *, flushing=False):
        from agent.context_compressor import _DB_PERSISTED_MARKER
        from persistence.conversation.messages import TranscriptRead
        from session_rules.turns import TOOL_CALL_UIDS, message_uid_or_none
        self.active()
        rows = messages[self.start:]
        require(rows and rows[0]['role'] == 'assistant')
        snapshot = tuple(encode(row) for row in rows)
        # A flush can only extend the verified prefix. Matching edits to both
        # SQLite and the mutable host rows must never redefine that prefix.
        require((snapshot[:len(self.flushed)] if flushing else snapshot) == self.flushed, 'persistence')
        stored = self.store.messages.read_transcript(self.session, TranscriptRead(latest=True, limit=len(rows)))
        for row, saved in zip(rows, stored, strict=True):
            require(row.get(_DB_PERSISTED_MARKER) is True and type(row.get('_row_id')) is int
                    and row['_row_id'] == saved.id > 0 and saved.session_id == self.session)
            require(saved.message_uid and saved.message_uid == message_uid_or_none(row) and saved.role == row['role'])
        request = stored[0]
        require(request.tool_calls == rows[0]['tool_calls'] and request.content == rows[0]['content'])
        uids = strict_json(request.tool_call_uids)
        ids = [call['id'] for call in request.tool_calls]
        require(uids == rows[0].get(TOOL_CALL_UIDS) and set(ids) == set(uids))
        require(len(set(uids.values())) == len(ids) and all(type(u) is str and u for u in uids.values()))
        for i, result in enumerate(stored[1:]):
            require(result.role == 'tool' and result.tool_call_id == rows[i+1]['tool_call_id'] == ids[i])
            require(result.tool_call_uid == uids[ids[i]] and result.content == rows[i+1]['content'])
        if flushing:
            self.flushed = snapshot
        return request.message_uid, uids

    def flush(self, messages, persist=None):
        with _checked(self.agent):
            self.active()
            if persist is None:
                persist = self.agent._flush_messages_to_session_db
            # Persistence adds row IDs and UIDs, but must preserve the payload.
            def payload():
                return tuple(encode([row['role'], row['content'], row.get('tool_calls'), row.get('tool_call_id')])
                             for row in messages[self.start:])
            original = payload()
            require(persist(messages) is True, 'persistence')
            require(payload() == original, 'persistence')
            self.verify(messages, flushing=True)
            return True

    @contextmanager
    def tracking(self, messages, refresh):
        """Keep stock attempt timing: never pre-book a veto, replay or skipped suffix."""
        from tools.context import before_tool_handler
        a = self.agent
        with _checked(a):
            require(callable(before_tool_handler.get()))
            uid, calls = self.verify(messages)
            ids = tuple(call['id'] for call in messages[self.start]['tool_calls'])
            attempts = {}
            require(self.store.messages.tool_attempt_counts(self.session, uid) == {})

        def checked_refresh(call_id):
            # The stock recorder silently ignores an unrecognised session/call.
            # Verify its commit at the actual write boundary, after middleware.
            with _checked(a):
                self.active()
                index = len(self.flushed) - 1
                require(0 <= index < len(ids) and ids[index] == call_id, 'persistence')
                attempts[calls[call_id]] = 1
                require(self.store.messages.tool_attempt_counts(self.session, uid) == attempts, 'persistence')
            refresh(call_id)
            with _checked(a):
                require(self.verify(messages) == (uid, calls), 'persistence')
                require(self.store.messages.tool_attempt_counts(self.session, uid) == attempts, 'persistence')
                self.active()

        # The pinned executor treats None as success. Narrow its contract only
        # for this exclusively owned turn; restore the original binding on exit.
        persist = a._flush_messages_to_session_db
        shadowed = '_flush_messages_to_session_db' in vars(a)
        a._flush_messages_to_session_db = lambda rows: self.flush(rows, persist)
        try:
            yield checked_refresh
            with _checked(a):
                require(len(messages) == self.start + 1 + len(calls), 'persistence')
                require(self.verify(messages) == (uid, calls), 'persistence')
        finally:
            if shadowed:
                a._flush_messages_to_session_db = persist
            else:
                del a._flush_messages_to_session_db
