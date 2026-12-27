"""Private coordinator, not an authorization path. The trusted host binds the
original singleton to its index and holds dispatch synchronous through return.
Reads demonstrate state, not causality or a server-side compare-and-swap.
"""
from contextlib import nullcontext
import hashlib

from . import batch_preflight as preflight, changes, core
from .changes import canonical
from .core import require
from .ledger import REFUSALS


def _digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def _reply(raw, native, creating, contract=None, change=None):
    require(type(raw) is str and len(raw.encode()) <= 262144)
    reply = core.strict_json(raw)
    canonical(reply)
    if contract:
        try:
            return contract.acknowledgement(change['operation'], change, raw)
        except ValueError:
            # Only definite refusals may survive a rejected contract. Never
            # turn a different success shape into evidence of execution.
            if contract.write.response.json_result and type(reply.get('result')) is str:
                reply['result'] = core.strict_json(reply['result'])
    layers = tuple(changes.response_layers(reply))
    refusals = set()
    for layer in layers:
        if layer.get('denied') is True or layer.get('error') == 'denied' or layer.get('status') == 'denied':
            refusals.add('denied')
        if layer.get('requires_approval') is True or layer.get('status') == 'approval_required':
            refusals.add('approval_required')
    if refusals:
        require(len(refusals) == 1)
        for layer in layers:
            # A receipt alongside a veto is conflicting evidence. Do not
            # record a terminal refusal when a second shape could be success.
            require(layer.keys() <= {'result', 'data', 'structuredContent', 'status', 'error', 'isError',
                                     'denied', 'requires_approval', 'success', 'verified', 'ok', 'complete'})
            require(len(layer.keys() & {'result', 'data', 'structuredContent'}) <= 1)
            # Missing controls are optional; present controls must affirm a
            # refusal, not merely be falsy. Cross-layer conflicts are checked
            # below, including an error code contradicting another marker.
            for key in layer.keys() & {'denied', 'requires_approval', 'isError'}:
                require(layer[key] is True)
            for key in layer.keys() & {'success', 'verified', 'ok', 'complete'}:
                require(layer[key] is False)
            if 'status' in layer:
                require(type(layer['status']) is str and layer['status'] in REFUSALS)
            if 'error' in layer:
                require(type(layer['error']) is str and layer['error'] in refusals)
        return refusals.pop()
    require(contract is None)
    changes.check_write_reply(reply, native and creating)
    if native:
        require(reply.get('success') is True)
    return reply


def run(request_id, store, request, rules, *, validate, readback, fresh, audit, progress=None,
        dispatch=None, dispatch_scope=None):
    require((dispatch is None) != (dispatch_scope is None))
    results = [] if progress is None else progress
    require(type(results) is list and not results)
    outcome = dict(complete=False, results=results)
    try:
        snapshot, policy = preflight._copy(request), preflight._copy(rules)
        items = snapshot['calls']
        require(set(snapshot) == {'calls'} and type(items) is list and 1 <= len(items) <= 64)
        results.extend(dict(status='unknown') for _ in items)
        with store.batch(request_id):
            binding = _digest(['ordinary-batch-v1', request_id, snapshot, policy])
            keys = [_digest([binding, i]) for i in range(len(items))]
            store.bind_plan(request_id, keys)
            entries = [store.entry(key) for key in keys]
            start = sum(state is not None for state, _ in entries)
            # Claims must form a prefix. Never step over an unresolved child.
            require(all(state is not None for state, _ in entries[:start]))
            for i, (state, _) in enumerate(entries[:start]):
                if state in REFUSALS:
                    results[i]['status'] = state
            for i in range(start, len(items)):
                results[i]['status'] = 'not_started'

            def check():
                preflight._check(fresh())
                require(canonical(preflight._copy(request)) == canonical(snapshot))
                require(canonical(preflight._copy(rules)) == canonical(policy))

            def verify(name, lookup, expected, *, after_write=False):
                preflight._validate(validate, name, lookup, False)
                check()
                bound = lookup.copy()
                record = changes.clean(preflight._copy(readback(name, bound)))
                check()
                require(canonical(bound) == canonical(lookup))
                require(changes.matches_readback(name, record, expected, after_write=after_write))

            receipts = {}

            def unique(i, identifier):
                require(type(identifier) is int and 0 < identifier < 2**63)
                previous = receipts.setdefault(identifier, i)
                if previous != i:
                    results[previous] = dict(status='unknown')
                    store._duplicate_receipt(keys[i], keys[previous], identifier)
                    audit(previous, 'unknown')
                    raise ValueError('duplicate receipt')

            for i, (_, identifier) in enumerate(entries):
                if identifier is not None:
                    try:
                        unique(i, identifier)
                    except Exception:
                        audit(i, 'unknown')
                        raise

            def confirm(i, before=None):
                state, identifier = entries[i]
                key, item = keys[i], items[i]
                owned = False
                if state is None:
                    results[i]['status'] = 'failed'
                try:
                    rule, change, lookup = preflight._prepare(item, policy)
                    native = item['name'] == 'upservice_tasks'
                    creating = rule['kind'] == 'create'
                    check()
                    preflight._validate(validate, item['name'], item['arguments'], True)
                    if state is None:
                        if not creating:
                            verify(rule['read'], lookup, before)
                        check()
                        results[i]['status'] = 'unknown'
                        require(store.claim(key) is True)
                        owned = True
                        check()
                        boundary = dispatch_scope(i) if dispatch_scope is not None else nullcontext(dispatch(i))
                        with boundary as raw:
                            reply = _reply(raw, native, creating, rule.get('contract'), change)
                            if reply in REFUSALS:
                                owned = False  # Never append a second finish on storage failure.
                                store.finish(key, reply)
                                results[i]['status'] = reply
                                raise ValueError('refused')
                            # Save evidence before post-dispatch freshness, audit or GET.
                            if creating:
                                result = reply.get('result', reply)
                                identifier = changes._create_record(result, native)['id']
                                if identifier in receipts:
                                    owned = False  # Conflict finalizes both receipts.
                                    unique(i, identifier)
                                store.receipt(key, identifier)
                                if native:
                                    require(changes.clean(result).get('verified') is True)
                            else:
                                changes._ack_update(reply, native, change['target'], store, key)
                    if creating:
                        unique(i, identifier)
                        if 'contract' in rule:
                            lookup = {rule['contract'].read.arg: identifier}
                        else:
                            lookup = dict(action='get', task_id=identifier) if native else dict(id=identifier)
                        target = identifier
                    else:
                        require(identifier is None)
                        if state not in (None, 'verified'):
                            require(store._can_reconcile_update(key) is True)
                        target = change['target']
                    check()
                    verify(rule['read'], lookup, dict(change['after'], id=target), after_write=True)
                    if owned:
                        owned = False  # Never try a second finish, even on audit failure.
                        store.finish(key, 'verified')
                    elif state != 'verified':
                        store.reconcile(key)
                    require(audit(i, 'verified') is None)
                    results[i] = dict(status='verified', id=identifier) if creating else dict(status='verified')
                except Exception:
                    try:
                        status = results[i]['status']
                        audit(i, status if status == 'failed' or status in REFUSALS else 'unknown')
                    finally:
                        if owned:
                            store.finish(key, 'unknown')
                    raise

            # Restore terminal evidence even if an earlier GET now fails.
            for i, (state, _) in enumerate(entries[:start]):
                if state in REFUSALS:
                    require(audit(i, state) is None)
            for i in range(start):
                require(entries[i][0] not in REFUSALS)
                confirm(i)
            if start < len(items):
                steps = preflight.build(dict(calls=items[start:]), policy,
                                        validate=validate, readback=readback, fresh=fresh)
                # Each child has its own immutable snapshot commitment, so a
                # resumed suffix never needs the old values of a verified prefix.
                steps = [core.strict_json(raw) for raw in steps]
                for i, step in enumerate(steps, start):
                    if 'before' in step:
                        store.bind_plan('before:' + keys[i], [_digest([keys[i], step['before']])])
                for i, step in enumerate(steps, start):
                    confirm(i, step.get('before'))
            check()
        outcome['complete'] = True
    except Exception:
        pass  # Never expose handler data. Pending claims also prevent replay.
    finally:
        # The last reply also commits the batch. A failed final check or
        # lock exit must not publish all-success, even on interrupted replay.
        # Keep the durable per-step verifications intact for read-only replay.
        if not outcome['complete'] and results and all(r['status'] == 'verified' for r in results):
            results[-1] = dict(status='unknown')
    return outcome
