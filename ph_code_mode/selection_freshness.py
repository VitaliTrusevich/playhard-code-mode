"""Extra veto for the private selection scheduler, never a grant.

The pinned stock worker propagates context. Revocation is shared with copied
contexts; the host still owns continuation, approvals and one-shot execution.
Two bounded linked snapshots per attempted write detect projected drift only:
there is no atomic cross-service compare-and-write, no cancellation of a
handler already entered and no rollback of a verified prefix.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event

from . import core
from .core import require

_active = ContextVar('phcm_selection_veto', default=None)


@contextmanager
def pinned(route):
    """Keep the host veto independent of plugin registration and bridge unwrap."""
    from tools.calls import _phcm_selection_route
    require(_phcm_selection_route.get() is None)
    token = _phcm_selection_route.set(route)
    try:
        yield
    finally:
        _phcm_selection_route.reset(token)


@contextmanager
def scoped(children, items, refresh, proof_check=None):
    require(_active.get() is None)
    expected = {child.id: core.encode(item) for child, item in zip(children, items, strict=True)}
    require(len(expected) == len(items))
    closed = Event()

    def check(call_id, name, args, fresh):
        require(not closed.is_set() and expected.get(call_id) == core.encode(dict(name=name, arguments=args)))
        refresh(call_id)
        fresh()
        # Persistence and ordinary checks can outlive the original FIFO proof.
        # Revalidate the bound receipt, never reinterpret the request here.
        if proof_check is not None:
            proof_check()
        require(not closed.is_set() and _active.get() is check)

    token = _active.set(check)
    try:
        yield
    finally:
        closed.set()
        _active.reset(token)


def before_write(call_id, name, args, fresh):
    check = _active.get()
    if check is None:
        # A claimed selection must not degrade to an ordinary continuation.
        from .route_admission import _handoff
        require(_handoff.get() is None)
        return
    check(call_id, name, args, fresh)
