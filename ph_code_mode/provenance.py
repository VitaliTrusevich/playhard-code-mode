"""Private, opt-in evidence for a single-profile Telegram FIFO. No tool or grant.

The gateway bootstraps the active ordinary route at publication. On reconnect only
the replacement runner._phcm_input.take is valid. Call take(event) once
inside the bound execution. None means unproven, never permission to infer the
instruction from history or model text. The result is not a MessageEvent and
must not be substituted for one in turn checks. No registration on import.
Only plain, unthreaded DMs qualify. Evidence expires 120 seconds after send.
At capacity (4096), reject new evidence until replay entries safely expire.
"""
from contextlib import contextmanager
from dataclasses import dataclass
from functools import wraps
import json
from os import getpid
from threading import Lock
from time import monotonic, time
from weakref import ref

from .core import require

_LIMIT = 4096
_TTL = 120


def _deny_on_error(fn):
    @wraps(fn)
    def checked(*args):
        try:
            return fn(*args)
        except Exception:
            # This observer must not change the gateway result or log content.
            return None
    return checked


def _wire(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), allow_nan=False)


@dataclass(frozen=True, slots=True, repr=False)
class HumanInput:
    text: str
    profile_id: str
    user_id: str
    chat_id: str
    message_id: str
    update_id: int
    session_key: str
    session_id: str
    admission_id: str
    seq: int
    generation: int


@dataclass(frozen=True, slots=True, repr=False)
class _Original:
    text: str
    uid: str
    mid: str
    update: int
    timestamp: str
    sent: float
    expires: float

    def fresh(self, wall, tick):
        require(0 <= wall - self.sent < _TTL and tick < self.expires)

    def check(self, event, bridge):
        from gateway.platforms.event import MessageEvent, MessageType
        from gateway.config import Platform
        from gateway.session import SessionSource
        with bridge.lock:
            self.fresh(*bridge.seen.sample())
        require(type(event) is MessageEvent)
        source = event.source
        require(type(source) is SessionSource and source.platform is Platform.TELEGRAM)
        require(source.chat_type == 'dm' and source.is_bot is False and source.thread_id is None)
        require(source.profile is None and not source.delivered_via_upstream_relay)
        require(event.user_id == source.user_id == source.chat_id == self.uid)
        require(event.message_id == source.message_id == self.mid)
        require(type(event.platform_update_id) is int and event.platform_update_id == self.update)
        require(event.timestamp.isoformat() == self.timestamp and event.message_type is MessageType.TEXT)
        require(type(event.text) is str and event.text == self.text and not event.get_command())
        require(event.allow_gateway_control is True and not event.metadata and not event.media_urls)
        require(event.internal is event.inherit_channel_pin is event.voice_consult is False)
        require(event.prompt_response is event.edit_revision is event.reply_anchor_override is None)
        require(event.ledger_message_id is event._goal_round is event.reply_to_message_id is None)
        require(event._turn_origin is event._turn_client is None and not event.voice_text_mirror)
        require(not any(getattr(event, name, False) for name in (
            '_fifo_only', '_rewritten_from', '_hermes_startup_restore_replay', '_busy_observed')))


def _projection(event):
    from gateway.session_envelope import _EVENT_FIELDS, _CONTEXT_FIELDS
    fields = {k: getattr(event, k) for k in _EVENT_FIELDS}
    fields.update({k: getattr(event, k) for k in _CONTEXT_FIELDS if getattr(event, k) is not None})
    return dict(source=dict(event.source.to_dict(), is_bot=event.source.is_bot), event=fields,
                timestamp=event.timestamp.isoformat())


@dataclass(frozen=True, slots=True, repr=False)
class _Candidate:
    bridge: object
    original: _Original
    event_ref: object
    source_ref: object
    projection: str
    raw_id: int

    def check(self, event):
        self.original.check(event, self.bridge)
        require(self.event_ref() is event and self.source_ref() is event.source)
        require(id(event.raw_message) == self.raw_id and event._goal_reply is None)
        require(_wire(_projection(event)) == self.projection)

    @_deny_on_error
    def prepare(self, authority, event, source, route):
        from gateway.session_ingress_context import capture_provenance
        self.check(event)
        self.bridge.scope(authority)
        require(source is event.source and authority.runner._adapter_for_source(source) is self.bridge.adapter)
        transport = capture_provenance(authority.runner, event)
        require(transport['runtime_home'] == transport['transport_home'] == self.bridge.home)
        require(transport['platform'] == 'telegram' and 'relay' not in transport)
        require(route == authority.runner.session_store._generate_session_key(source))
        envelope = dict(_projection(event), route=route, provenance=transport)
        payload = _wire(dict(text=self.original.text, native_text_v1=envelope))
        principal = 'messaging:' + _wire([None, 'telegram', source.chat_id, None, source.user_id])

        @_deny_on_error
        def publish(row, raw):
            # Only called in the writer after a *new* admission committed. A
            # drain racing ahead of publication sees no proof and stays stock.
            self.check(event)
            require(event.raw_message is raw and row.status == 'queued' and row.intent == 'queue')
            require(row.request_id == self.original.mid and row.principal_id == principal)
            require(_wire(row.payload) == payload)
            key = (row.admission_id, row.seq, row.target_session_id, row.request_id, principal, payload)
            with self.bridge.lock:
                self.bridge.current()
                self.bridge.committed[row.admission_id] = (key, self.original, route)
        return publish


class _Replay(dict):
    """Message fences and clock watermarks share the bridge lock across reconnects."""

    def __init__(self):
        super().__init__()
        self.tick = monotonic()
        self.wall = time()
        self.offset = self.wall - self.tick
        self.retired_update = 0
        self.retired_sent = 0

    def sample(self):
        tick, wall = monotonic(), time()
        # Reject regressions and clock steps before changing either watermark.
        # Allow 1 ms sampling jitter, never extra lifetime on either clock.
        require(tick >= self.tick)
        if wall < self.wall or abs((wall - tick) - self.offset) > 0.001:
            # A step (NTP, VM resume) refuses this sample only. Deadlines stay
            # monotonic, so adopting the new wall clock never extends them.
            self.tick, self.wall, self.offset = tick, wall, wall - tick
            require(False)
        self.tick, self.wall = tick, wall
        return wall, tick

    def reserve(self, key, update, updates, sent, expires):
        if len(self) >= _LIMIT:
            for prior, (uid, date, deadline) in list(self.items()):
                if self.wall - date >= _TTL and self.tick >= deadline:
                    # A retired update must not reappear with a newer date/ID.
                    self.retired_update = max(self.retired_update, uid)
                    self.retired_sent = max(self.retired_sent, date)
                    updates.remove(uid)
                    del self[prior]
        require(len(self) < _LIMIT and key not in self and update not in updates)
        require(update > self.retired_update and sent > self.retired_sent)
        self[key] = update, sent, expires
        updates.add(update)


class _Bridge:
    def __init__(self, authority, adapter, route_check=None):
        self.route_check = route_check
        self.authority = authority
        self.adapter = adapter
        self.adapter_type = type(adapter)
        self.retired = False
        self.home = str(authority.persistence.scope.profile_dir.resolve())
        self.identity = getpid(), authority.profile_id, authority.epoch
        self.seen = _Replay()
        self.started = int(self.seen.wall)
        self.lock = Lock()
        self.candidates = {}
        self.committed = {}
        self.active = {}
        self.taken = {}
        self.updates = set()

    def current(self):
        from gateway.config import Platform
        runner = self.authority.runner
        require(not self.retired and runner.adapters.get(Platform.TELEGRAM) is self.adapter)
        require(type(self.adapter) is self.adapter_type and self.adapter.gateway_runner is runner)
        require(runner._phcm_input is self.adapter._phcm_input is self)

    @_deny_on_error
    def rotate(self, runner, adapter):
        # Called at publication, not construction: failed/superseded attempts
        # must not receive the bridge. Never retarget a retained take callback.
        with self.lock:
            require(self.authority.runner is runner and runner._phcm_input is self)
            if self.adapter is adapter:
                return
            self.retired = True
            self.candidates.clear()
            self.committed.clear()
            self.active.clear()
            self.taken.clear()
            if vars(self.adapter).get('_phcm_input') is self:
                del self.adapter._phcm_input
            # Invalid replacement: remain retired, but keep the replay fence
            # on the runner for the next legitimate reconnection.
            self.check_authority(self.authority)
            _check_adapter(runner, adapter)
            require('_phcm_input' not in vars(adapter))
            successor = _Bridge(self.authority, adapter, self.route_check)
            successor.lock = self.lock
            successor.seen, successor.updates = self.seen, self.updates
            runner._phcm_input = adapter._phcm_input = successor

    def check_authority(self, authority):
        from hermes_constants import get_hermes_home
        require(authority is self.authority and authority.runner.session_authority is authority)
        require((getpid(), authority.profile_id, authority.epoch) == self.identity)
        require(str(get_hermes_home().resolve()) == self.home and not authority.runner.config.multiplex_profiles)

    def scope(self, authority):
        self.check_authority(authority)
        if self.route_check is not None:
            self.route_check()
        self.current()

    @_deny_on_error
    def snapshot(self, adapter, update, msg):
        from telegram import Message, Update, User, Chat
        self.scope(self.authority)
        require(adapter is self.adapter and type(update) is Update and update.message is msg)
        require(type(msg) is Message and type(msg.from_user) is User and type(msg.chat) is Chat)
        require(msg.chat.type == 'private' and msg.from_user.is_bot is False and msg.chat.id == msg.from_user.id)
        require(all(type(i) is int and i > 0 for i in (msg.chat.id, msg.from_user.id, msg.message_id, update.update_id)))
        require(type(msg.text) is str and 0 < len(msg.text) <= 4096 and msg.text.strip())
        # Fail closed on new Telegram fields, legacy forwarding metadata,
        # business/offline senders, edits, mixed updates, topics and rich text.
        require(not update.api_kwargs and not msg.api_kwargs and set(update.to_dict()) == {'update_id', 'message'})
        body = msg.to_dict()
        for flag in ('channel_chat_created', 'delete_chat_photo', 'group_chat_created', 'supergroup_chat_created'):
            require(body.pop(flag, False) is False)
        require(set(body) == {'from', 'chat', 'message_id', 'date', 'text'})
        require(msg.date.tzinfo is not None)
        sent = msg.date.timestamp()
        # The transport gate can delegate admission. Reserve Code Mode evidence
        # only for a sender independently authorized by the gateway.
        source = adapter.build_source(chat_id=str(msg.chat.id), chat_type='dm',
                                      user_id=str(msg.from_user.id), message_id=str(msg.message_id))
        runner = self.authority.runner
        require(runner._is_user_authorized_for_source(source, allow_adapter_delegation=False) is True)
        with self.lock:
            key = msg.chat.id, msg.message_id
            wall, now = self.seen.sample()
            age = wall - sent
            require(self.started <= sent and 0 <= age < _TTL)
            expires = now + (_TTL - age)
            self.candidates = {k: v for k, v in self.candidates.items()
                               if v.event_ref() is not None and v.original.expires > now}
            self.committed = {k: v for k, v in self.committed.items() if v[1].expires > now}
            self.seen.reserve(key, update.update_id, self.updates, sent, expires)
        return _Original(msg.text, str(msg.chat.id), str(msg.message_id), update.update_id,
                         msg.date.isoformat(), sent, expires)

    @_deny_on_error
    def capture(self, original, event, msg):
        candidate = _Candidate(self, original, ref(event), ref(event.source), _wire(_projection(event)), id(msg))
        candidate.check(event)
        with self.lock:
            self.current()
            self.candidates[id(event)] = candidate

    def discard(self, *events):
        with self.lock:
            for event in events:
                self.candidates.pop(id(event), None)

    @_deny_on_error
    def begin(self, event):
        with self.lock:
            candidate = self.candidates.pop(id(event), None)
        if candidate is not None:
            candidate.check(event)
            return candidate

    def live(self, proof):
        authority = self.authority
        live = authority.sessions[proof.session_id]
        require(live.route == proof.session_key and authority.executing[proof.session_id] == proof.generation)
        with live.event_stream.lock:
            require(live.event_stream.execution == dict(authority_epoch=authority.epoch,
                    execution_generation=proof.generation, admission_id=proof.admission_id))

    @_deny_on_error
    def claim(self, authority, session, row):
        with self.lock:
            item = self.committed.pop(row['admission_id'], None)
            for sibling in row.get('batch_ids', ()):
                self.committed.pop(sibling, None)
        if item is None:
            return None
        self.scope(authority)
        key, original, route = item
        with self.lock:
            original.fresh(*self.seen.sample())
        require('batch_ids' not in row and 'goal_reply' not in row and 'batch' not in row)
        require(row['status'] == 'started' and row['intent'] == 'queue' and row['owner_epoch'] == authority.epoch)
        require(session.profile_id == authority.profile_id and session.session_id == row['target_session_id'])
        require(all(type(row[k]) is int for k in ('generation', 'seq', 'owner_epoch')))
        require(key == (row['admission_id'], row['seq'], session.session_id, row['request_id'],
                        row['principal_id'], _wire(row['payload'])))
        proof = HumanInput(original.text, authority.profile_id, original.uid, original.uid, original.mid,
                           original.update, route, session.session_id, row['admission_id'], row['seq'], row['generation'])
        self.live(proof)
        return proof, original, key[-1]

    @contextmanager
    def execution(self, item, event):
        interpreter = vars(self.authority.runner).get('_phcm_interpreter')
        with self.lock:
            if not self.retired:
                self.active[id(event)] = (item, event, event.source)
        try:
            if interpreter is None:
                yield
            else:
                from .gateway_turn import _execution
                with _execution(self, event, interpreter):
                    yield
        finally:
            with self.lock:
                self.active.pop(id(event), None)
                self.taken.pop(id(event), None)

    @_deny_on_error
    def take(self, event):
        with self.lock:
            active = self.active.pop(id(event), None)
            if active is None:
                return None
            self.taken[id(event)] = active
        return self.recheck(event, active[0][0])

    def recheck(self, event, receipt):
        from gateway.session_context import _SESSION_TURN_EVENT
        from gateway.session_ingress import executing_admission
        from .ingress import _bound
        with self.lock:
            active = self.taken.get(id(event))
        require(active is not None and active[0][0] is receipt)
        (proof, original, payload), current, source = active
        self.scope(self.authority)
        runner = self.authority.runner
        require(runner._adapter_for_source(source) is self.adapter)
        require(runner._is_user_authorized_for_source(source, allow_adapter_delegation=False) is True)
        self.live(proof)
        require(executing_admission.get() is True and _SESSION_TURN_EVENT.get() is current is event)
        require(source is event.source and event.raw_message is None and event._restored_native_input is True)
        original.check(event, self)
        require(type(event._claimed_owner[1]) is int and event._claimed_owner == (proof.session_id, proof.generation))
        require(type(event._goal_reply) is tuple and type(event._goal_reply[0]) is tuple)
        require(type(event._goal_reply[0][0]) is int and type(event._goal_reply[0][1]) is str
                and event._goal_reply == ((proof.seq, proof.text),))
        envelope = json.loads(payload)['native_text_v1']
        require(_projection(event) == {k: envelope[k] for k in ('event', 'source', 'timestamp')})
        expected = dict(session_key=proof.session_key, session_id=proof.session_id, actor_id=proof.user_id)
        for k in ('platform', 'chat_type', 'chat_id', 'user_id', 'message_id', 'scope_id', 'profile',
                  'thread_id', 'parent_chat_id', 'user_id_alt'):
            expected[k] = envelope['source'].get(k) or ''
        require(all(_bound(k) == v for k, v in expected.items()))
        with self.lock:
            require(self.taken.get(id(event)) is active)
            self.current()
            original.fresh(*self.seen.sample())
            return proof

    def release(self, event, proof):
        # Revoke copies of the resolver before the enclosing FIFO drain exits.
        with self.lock:
            active = self.taken.get(id(event))
            if active is not None and active[0][0] is proof:
                del self.taken[id(event)]


def _check_adapter(runner, adapter):
    import sys
    from pathlib import Path
    from gateway import config
    from gateway.platform_registry import platform_registry

    require(runner.adapters.get(config.Platform.TELEGRAM) is adapter)
    # Directory discovery imports the bundle again under a home-scoped name.
    # Anchor both import paths to the host tree, never to the supplied class.
    canonical = sys.modules.get('plugins.platforms.telegram.adapter')
    if canonical is not None and type(adapter) is canonical.TelegramAdapter:
        module = canonical
    else:
        entry = platform_registry.get('telegram')
        require(entry is not None)
        module = sys.modules.get(entry.adapter_factory.__module__)
        require(module is not None and entry.adapter_factory is getattr(module, '_build_adapter', None))
    bundled = Path(config.__file__).resolve().parents[1] / 'plugins/platforms/telegram/adapter.py'
    require(Path(module.__spec__.origin).resolve() == bundled and type(adapter) is module.TelegramAdapter)
    require(adapter.gateway_runner is runner and adapter.platform is config.Platform.TELEGRAM)


def bootstrap(runner, adapter, route):
    """Use only the current profile's opt-in ordinary route, never a tool argument."""
    from hermes_cli.plugins import get_plugin_manager
    from . import core, policy
    from .ordinary_adapter import Route

    name = type(route).__module__
    require(type(route) is Route)

    def current():
        # Re-registration replaces the route; never pin the one seen at startup.
        manager = get_plugin_manager()
        live = getattr(manager, '_phcm_ordinary', None)
        require(type(live).__name__ == 'Route' and type(live).__module__ == name)
        require(live.ctx._manager is manager)
        live.current()
        config = policy()
        require(config.get('enabled') is True and config.get('ordinary_changes') is True)
        require(core.encode(config, 262144) == live.snapshot)

    current()
    authority = runner.session_authority
    require(authority.runner is runner)
    bind(authority, adapter, _current=current)
    # Root-owned policy only. The existing gateway patch invokes this at native
    # adapter publication, not from an inbound message or a tool call.
    if policy().get('gateway_test_interpreter') is True:
        from .gateway_turn import _interpret_test_rename, install
        install(runner, _interpret_test_rename)


def bind(authority, adapter, *, _current=None):
    """Trusted bootstrap only. One registration per single-profile runner."""
    runner = authority.runner
    _check_adapter(runner, adapter)
    require(not runner.config.multiplex_profiles and runner.session_authority is authority)
    require('_phcm_input' not in vars(runner) and '_phcm_input' not in vars(adapter))
    bridge = _Bridge(authority, adapter, _current)
    bridge.check_authority(authority)
    runner._phcm_input = adapter._phcm_input = bridge
    return bridge.take
