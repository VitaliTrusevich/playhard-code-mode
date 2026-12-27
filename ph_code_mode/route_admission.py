"""Durable event routing, independent of turn, catalog and mutable pre-images."""
from contextlib import contextmanager
from contextvars import ContextVar
from hashlib import sha256
from threading import Lock

from . import core, ordinary_batch
from .core import require
from .ledger import PlanConflict

_handoff = ContextVar('phcm_selection_handoff', default=None)


class RouteBusy(BlockingIOError):
    """Only failure to acquire the event lock, never an internal I/O error."""


def _key(label, key):
    return sha256((label + ':' + key).encode()).hexdigest()


def bind_route(store, key, route, plan):
    """Caller holds the event lock. Never occupy a slot on a known conflict."""
    # A legacy plan can exist without a route. Check it before reserving one.
    bound = store.status(_key('request', key)) is not None
    if bound:
        store.bind_plan(key, plan)
    store.bind_plan('route:' + key, [_key(route, key)])
    if not bound:
        store.bind_plan(key, plan)


def select(store, key):
    # The original plan slot also fences managed apply, even when no write
    # plan exists. Do not disturb an existing ordinary/managed plan on conflict.
    require(_handoff.get() is None)
    with store.batch(key):
        marker = [_key('selection-route', key)]
        bind_route(store, key, 'selection-route', marker)
        return store.claim(_key('selection-once', key))


def _batch_binding(key, items, rules):
    return ordinary_batch._digest(['ordinary-batch-v1', key, dict(calls=items), rules])


def bind_selection(store, key, first, digest, items, route):
    with store.batch(key):
        store.bind_plan('selection:' + key, [digest])
        if not first:
            # Never resume a suffix, even if a prior delivery was interrupted
            # before its first ledger claim. Completed batches may repeat GETs.
            require(len(items) > 1, 'already_submitted')
            rules = core.strict_json(route.snapshot.decode())['mutations']
            hash_plan = ordinary_batch._digest
            binding = _batch_binding(key, items, rules)
            require(all(store.status(hash_plan([binding, i])) == 'verified'
                        for i in range(len(items))), 'already_submitted')


class _SelectedStore:
    """Keep operation IDs and locks unchanged; nest the exact stock plan."""
    def __init__(self, store, key, first):
        self.store, self.key, self.first = store, key, first

    def __getattr__(self, name):
        return getattr(self.store, name)

    def bind_plan(self, request_id, keys):
        if request_id == self.key:
            request_id = 'selection-write:' + request_id
        self.store.bind_plan(request_id, keys)

    def claim(self, key):
        require(self.first)
        return self.store.claim(key)


@contextmanager
def handoff(key, children, request, first):
    """Only the exact scheduler submission may cross the route fence once."""
    require(_handoff.get() is None)
    expected = key, tuple(child.id for child in children), core.encode(request)
    lock = Lock()
    available = True

    def accept(actual):
        nonlocal available
        with lock:
            require(available and expected == actual)
            available = False
            return first

    token = _handoff.set(accept)
    try:
        yield
    finally:
        with lock:
            available = False
        _handoff.reset(token)


class _LockedStore:
    """The synchronous singleton observer borrows its caller's event lock."""
    def __init__(self, store, key, lock):
        self.store, self.key, self.lock = store, key, lock

    def __getattr__(self, name):
        return getattr(self.store, name)

    @contextmanager
    def batch(self, key):
        require(key == self.key)
        yield self.lock


@contextmanager
def singleton(store, key, call_id, request):
    # Keep admission, stock approval and finalization in one critical section.
    entered = False
    try:
        with store.batch(key) as lock:
            entered = True
            yield admit(_LockedStore(store, key, lock), key, (call_id,), request)
    except BlockingIOError:
        if entered:
            raise
        raise RouteBusy from None


def singleton_stop(store, key, operation, status=None, *, contract_item=None, rules=None):
    """Under the event lock, fence observer-less replies before publishing."""
    stops = (*ordinary_batch.REFUSALS, 'unknown')
    marker = _key('singleton-veto', key)

    def check_contract_plan():
        # observe_contract binds the whole singleton before preflight. Only
        # its exact policy + payload, never a batch prefix, may match here.
        if contract_item is None:
            return False
        binding = _batch_binding(key, [contract_item], rules)
        child = ordinary_batch._digest([binding, 0])
        try:
            store.bind_plan(key, [child])
        except PlanConflict:
            return False
        return store.status(child) is None

    if status is not None:
        require(status in stops)
        # A reply without the observer says nothing about an existing claim.
        if not isinstance(store, _SelectedStore) and store.status(_key('request', key)) is not None:
            if not check_contract_plan():
                return 'unknown'
        else:
            store.bind_plan(key, [operation])
        require(store.claim(marker))
        store.finish(marker, status)
    else:
        status = store.status(marker)
        if status is not None:
            try:
                store.bind_plan(key, [operation])  # original pre-plan veto
            except PlanConflict:
                require(check_contract_plan())
            # A crash while finalizing the marker cannot permit dispatch.
            if status == 'pending':
                status = 'unknown'
            require(status in stops)
    return status


def admit(store, key, call_ids, request):
    accept = _handoff.get()
    if accept is not None:
        first = accept((key, call_ids, core.encode(request)))
        return _SelectedStore(store, key, first)
    entered = False
    try:
        with store.batch(key):
            entered = True
            # A request-only legacy binding may belong to managed apply.
            # Don't prompt or take its route; ordinary replays already have one.
            if store.status(_key('request', 'route:' + key)) is None:
                require(store.status(_key('request', key)) is None, 'plan_conflict')
            store.bind_plan('route:' + key, [_key('ordinary-route', key)])
    except BlockingIOError:
        if entered:
            raise
        raise RouteBusy from None
    return store
