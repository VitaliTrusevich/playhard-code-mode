"""Opt-in, profile-local gateway binding, never a tool or a grant issuer.

Register once from a trusted host adapter. Keep the returned function private;
call it synchronously in that adapter's handler, supplying the original host
catalog (not model arguments). The pinned middleware carries IDs, NOT toolsets.
lookup(scope) remains responsible for independent, fresh grants and durable
replay control across restarts. No hook interprets or consumes user messages.
One adapter invocation per admission; expires after 120 seconds. Replay keys
never evict within a registration; at capacity new admissions fail closed.
"""
from contextvars import ContextVar
from dataclasses import dataclass
import json
from threading import Lock
from time import monotonic

from . import issuer
from .core import require, strict_json


def _fields(grant):
    # issuer.route regenerates every argument and compares the entire plan.
    steps = strict_json(grant.steps_json)
    require(type(steps) is list and 1 <= len(steps) <= 64)
    fields = []
    for step in steps:
        after = step['after'].copy()
        change = dict(operation=step['write'], after=after)
        if grant.concurrency == 'field_precheck':
            before = step['before'].copy()
            before.pop('id')
            change.update(target=after.pop('id'), before=before)
        fields.append(change)
    return fields


def _id(value):
    require(issuer._identifier(value))
    return value


def _wire(*parts):
    return json.dumps(parts, separators=(',', ':'))


def _bound(name):
    from gateway.session_context import bound_session_env
    return bound_session_env('HERMES_SESSION_' + name.removeprefix('session_').upper())


@dataclass
class _Event:
    origin: dict
    expires: float
    turn: tuple | None = None
    used: bool = False
    claimed: bool = False

    @property
    def identity(self):
        return tuple(self.origin[k] for k in ('platform', 'scope_id', 'chat_id', 'message_id'))

    def matches(self):
        # MESSAGE_ID is a routing anchor. A queued follow-up can replace
        # the bound MessageEvent without rebinding that anchor on this pin.
        from gateway.session_context import _SESSION_TURN_EVENT
        from gateway.session import SessionSource
        current = _SESSION_TURN_EVENT.get()
        source = getattr(current, 'source', None)
        if not isinstance(source, SessionSource):
            return False
        live = source.to_dict()
        return (monotonic() < self.expires and all(_bound(k) == v for k, v in self.origin.items())
                and getattr(current, 'message_id', None) == self.origin['message_id']
                and getattr(current, 'user_id', None) == self.origin['user_id']
                and all((live.get(k) if live.get(k) is not None else '') == v
                        for k, v in self.origin.items() if k not in ('session_key', 'session_id'))
                and _bound('actor_id') == self.origin['user_id'])

    def scope(self, catalog):
        o = self.origin
        actor = _wire(o['platform'], o['scope_id'], o['user_id'])
        source = _wire(*self.identity)
        return issuer.Scope(actor, source, *self.turn, *catalog)


class _Ingress:
    def __init__(self, tool_name, lookup):
        self.tool_name = _id(tool_name)
        require(callable(lookup) or (tool_name == 'tool_call' and lookup is None))
        self.lookup = lookup
        self.lock = Lock()
        self.events = {}
        self.seen = {}
        self.current = ContextVar('phcm_ingress', default=None)

    def admit(self, session_key=None, platform=None, source=None, message_id=None):
        with self.lock:
            if not issuer._identifier(session_key):
                self.events.clear()
                return
            self.events.pop(session_key, None)
            if type(source) is not dict or source.get('platform') != platform:
                return
            try:
                origin = dict(session_key=session_key, platform=_id(platform), message_id=_id(message_id),
                              chat_id=_id(source.get('chat_id')), user_id=_id(source.get('user_id')))
                for name in ('scope_id', 'thread_id', 'profile', 'parent_chat_id', 'user_id_alt', 'chat_type'):
                    value = source.get(name)
                    origin[name] = '' if value is None else _id(value)
                require(source.get('message_id') == message_id)
                require(source.get('guild_id', origin['scope_id']) == origin['scope_id'])
                # Session/turn changes or a different claimed sender must not
                # make a previously admitted transport message new again.
                event = _Event(origin, monotonic() + 120)
                previous = self.seen.get(event.identity)
                if previous is not None or len(self.seen) >= 65536:
                    active = self.events.get(previous)
                    if active and active.identity == event.identity:
                        del self.events[previous]
                    return
                self.seen[event.identity] = session_key
                self.events[session_key] = event
            except ValueError:
                return

    def start(self, session_id=None, task_id=None, turn_id=None, platform=None, sender_id=None,
              parent_session_id=None):
        with self.lock:
            key = _bound('session_key')
            event = self.events.pop(key, None)
            ids = session_id, task_id, turn_id
            if (event and event.turn is None and event.matches() and all(map(issuer._identifier, ids))
                    and parent_session_id == '' and platform == event.origin['platform']
                    and sender_id == event.origin['user_id'] and session_id == _bound('session_id')):
                event.turn = ids
                event.origin['session_id'] = session_id
                self.events[key] = event

    def execute(self, next_call, tool_name=None, session_id=None, task_id=None, turn_id=None, tool_call_id=None,
                args=None, original_args=None):
        binding = None
        selected = tool_name != 'ph_code_mode' or args == original_args == {'op': 'approved_changes'}
        if selected and tool_name == self.tool_name and issuer._identifier(tool_call_id):
            with self.lock:
                event = self.events.get(_bound('session_key'))
                if event and not event.claimed and event.turn == (session_id, task_id, turn_id) and event.matches():
                    event.claimed = True
                    binding = event
        token = self.current.set(binding)
        try:
            return next_call()
        finally:
            if binding is not None:
                with self.lock:
                    key = binding.origin['session_key']
                    if self.events.get(key) is binding:
                        del self.events[key]
            self.current.reset(token)

    def route(self, field_changes, *, enabled_tools, enabled_toolsets, disabled_toolsets):
        event = self.current.get()
        with self.lock:
            require(event is not None and not event.used)
            event.used = True
        catalog = enabled_tools, enabled_toolsets, disabled_toolsets
        require(all(type(names) in (tuple, list) for names in catalog))
        scope = event.scope(map(tuple, catalog))

        def recheck():
            with self.lock:
                require(self.events.get(event.origin['session_key']) is event and event.matches())

        def checked(candidate):
            recheck()
            grant = self.lookup(candidate)
            recheck()
            return grant

        if self.tool_name == 'ph_code_mode':
            require(field_changes is None)
            issuer.request_id(scope)
            initial = checked(scope)
            require(type(initial) is issuer.Grant and type(initial.scope) is issuer.Scope
                    and initial.scope == scope and initial.signature_required is False)

            def unchanged(candidate):
                grant = checked(candidate)
                require(grant == initial)
                return grant

            return issuer.route(scope, _fields(initial), unchanged)
        return issuer.route(scope, field_changes, checked)

    def ordinary(self, ids, catalog):
        # A stock call is already authorized (or refused) by Hermes, not by
        # lookup(). Keep this event available for read-only ledger replay.
        with self.lock:
            event = self.events.get(_bound('session_key'))
            require(event is not None and event.turn == ids and event.matches())
            key = issuer.replay_id(event.scope(catalog))

        def recheck():
            with self.lock:
                require(self.events.get(event.origin['session_key']) is event and event.matches())

        return key, recheck


def register_ordinary(ctx, config):
    from .ordinary_adapter import middleware
    ingress = _Ingress('tool_call', None)
    execute = middleware(ingress.ordinary, config)
    ctx.register_hook('post_gateway_admission', ingress.admit)
    ctx.register_hook('pre_llm_call', ingress.start)
    ctx.register_middleware('tool_execution', execute)


def register(ctx, *, tool_name, lookup):
    ingress = _Ingress(tool_name, lookup)
    ctx.register_hook('post_gateway_admission', ingress.admit)
    ctx.register_hook('pre_llm_call', ingress.start)
    ctx.register_middleware('tool_execution', ingress.execute)
    return ingress.route
