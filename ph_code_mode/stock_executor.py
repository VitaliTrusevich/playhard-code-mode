"""Private pinned-host bridge. No registry redispatch, tool or grant surface."""
from contextlib import contextmanager
import os
from threading import Lock
import time
import uuid

from . import batch_preflight, changes, core, issuer, journal, ordinary, ordinary_adapter as adapter, ordinary_batch
from .changes import canonical
from .core import require


def _result(row):
    return row if row['status'] == 'verified' else dict(row, error=row['status'])


def _verified_update_prefix(rows):
    # Creates have provisional checkpoints, never a verified update prefix.
    return len(rows) > 1 and all(row == dict(status='verified') for row in rows[:-1])


class _BatchStore:
    """Expose the pinned Ledger's flock descriptor only to this execution."""
    def __init__(self, store):
        self.store = store

    def __getattr__(self, name):
        return getattr(self.store, name)

    @contextmanager
    def batch(self, key):
        with self.store.batch(key) as lock:
            self.fd = lock.fileno()
            yield lock


class _Child:
    """One short-lived continuation owner, propagated to the stock worker."""
    def __init__(self, route, ids, catalog, ref, fresh, batch_fd):
        self.batch_fd = batch_fd
        self.route, self.ids, self.catalog = route, ids, catalog
        self.call_id, self.name, self.arguments = ref.call_id, ref.name, canonical(ref.args)
        self.fresh = fresh
        self.lock, self.open, self.raw = Lock(), True, None

    def send(self, name, args, proceed):
        from .selection_freshness import before_write
        require(name == self.name and canonical(args) == self.arguments)
        self.fresh()
        # Never hold the timeout/revocation lock across linked reads.
        before_write(self.call_id, name, args, self.fresh)
        with self.lock:
            require(self.open)
            self.open = False
            # Linux flock follows the open file description. A detached
            # handler retains the batch exclusion independently of the caller;
            # its durable pending/unknown claim outlives even process exit.
            lease = os.dup(self.batch_fd)
        try:
            self.raw = proceed()
            return self.raw
        finally:
            os.close(lease)

    def close(self):
        # Revoke late workers without joining an in-flight handler.
        with self.lock:
            self.open = False


def prepare(route, group, children):
    """Called by the splitter before the host's duplicate/delegate filters."""
    expected = tuple((id(tc), tc.function.name, tc.function.arguments) for tc in children)

    def execute(agent, message, messages, task_id, api_call_count):
        from agent import tool_executor as ex
        batch = tuple(message.tool_calls)
        start = len(messages)
        progress = []
        try:
            run(agent, message, messages, task_id, batch, progress)
        except KeyboardInterrupt:
            # Stock emits the cancellation hook. Pair only the missing rows,
            # including interrupts during verification or publication. Never
            # call a possibly executed write skipped or mutate a flushed row.
            paired = sum(row.get('role') == 'tool' for row in messages[start:])
            for i in range(paired, len(batch)):
                # Publication order is not execution evidence on replay.
                status = progress[i]['status'] if i < len(progress) else 'unknown'
                if status == 'not_started':
                    ex._append_skipped_tool_results(agent, messages, batch[i:], task_id,
                        content=canonical(dict(status=status, error='interrupted')))
                    break
                if status not in ordinary_batch.REFUSALS:
                    status = 'unknown'
                tc = batch[i]
                result = dict(status=status, error='interrupted')
                if paired == i == len(batch) - 1 and len(progress) == len(batch) and _verified_update_prefix(progress):
                    result.update(batch_complete=False, batch_results=[*progress[:-1], _result(dict(status=status))])
                text = canonical(result)
                messages.append(ex.tag_turn_row(ex.make_tool_result_message(
                    ex._tc_name(tc), text, ex._pairing_tool_call_id(tc), effect_disposition='unknown')))
            raise

    def run(agent, message, messages, task_id, batch, progress):
        from agent import tool_executor as ex
        ran = {}
        budget = ex._budget_for_agent(agent)
        published = 0
        publishing = False

        def publish(i, result):
            nonlocal published, publishing
            require(not publishing and published == i)
            # A failed publication may already have appended a row or emitted
            # its hook. Never retry it or dispatch another child on this turn.
            publishing = True
            if i in ran:
                ref, managed, duration = ran[i]
            else:
                ref = ex._parse_tool_call(agent, batch[i], flatten_probe=True).ref(task_id)
                managed = ex._ManagedToolResult(None, ref.args, ref.trace, blocked=True, dispatched=False)
                duration = 0.0
            text = canonical(_result(result))
            if isinstance(managed.result, (ex._ToolTimeoutResult, ex._ToolCancelledResult)):
                # Preserve the stock terminal hook claim and effect metadata.
                text = type(managed.result)(text)
            managed.result = text
            require(ex._publish_sequential_result(agent, messages, ref, managed, tool_duration=duration,
                    index=i + 1, budget=budget, transform_applied=True))
            published += 1
            publishing = False

        def intact():
            route.current()
            require(group is not None and len(message.tool_calls) == len(expected))
            for tc, fingerprint in zip(message.tool_calls, expected):
                require(tc._phcm_batch is execute and (id(tc), tc.function.name, tc.function.arguments) == fingerprint)

        try:
            intact()
            raw, entries = group
            request = core.strict_json(raw) if type(raw) is str else batch_preflight._copy(raw)
            require(issuer._json_value(request) and canonical(request) == canonical(dict(calls=entries)))
            require(len(entries) == len(batch) > 1 and all(route.protected(dict(calls=[item])) for item in entries))
            outcome = _run(route, request, agent, batch, messages, task_id, intact, ran, publish, progress)
            results = outcome['results']
            require(len(results) == len(batch))
            summary = list(map(_result, results))
            if not outcome['complete'] and _verified_update_prefix(results):
                results[-1] = dict(results[-1], batch_complete=False)
            # Only a completed create batch has final, distinct receipts.
            # Project from the detached checked request, never child replies.
            if outcome['complete'] and all(r['status'] == 'verified' and 'id' in r for r in results):
                for i, item in enumerate(request['calls']):
                    args = item['arguments']
                    fields = args['data'] if item['name'] == 'upservice_tasks' else args
                    # A resumed prefix was verified by GET only, even when
                    # the suffix passed all stock checks on this execution.
                    evidence = adapter._readback_evidence(route, item['name'], fields, dispatched=i in ran)
                    summary[i] = dict(results[i], request_index=i, **evidence)
                first = request['calls'][0]['name']
                if first == 'upservice_tasks' or 'write' in core.strict_json(route.snapshot.decode())['mutations'][first]:
                    results[-1] = dict(results[-1], batch_complete=True)
        except Exception:
            # No dispatch on this turn says nothing about a previous delivery.
            # Only the coordinator can prove an unclaimed suffix under lock.
            results = [dict(status='unknown') for _ in batch]
            summary = list(map(_result, results))

        if publishing:
            agent._incremental_persistence_failed = True
            return
        if results:
            # The last paired row resolves provisional creates. Never revise
            # a checkpoint: another create may have reused its receipt.
            results[-1] = dict(results[-1], batch_results=summary)
        for i in range(published, len(batch)):
            try:
                publish(i, results[i])
            except Exception:
                agent._incremental_persistence_failed = True
                return
        ex._finalize_tool_batch(agent, messages, task_id, len(batch), budget)
    return execute


def _run(route, request, agent, batch, messages, task_id, intact, ran, publish, progress):
    from agent import tool_executor as ex
    from tools import calls
    from . import change_store, policy
    require(adapter._current.get() is adapter._child.get() is calls._phcm_active.get() is None)
    items = request['calls']
    refs = []
    for tc, item in zip(batch, items):
        parsed = ex._parse_tool_call(agent, tc, flatten_probe=True)
        require(parsed.parse_error is parsed.scope_block is None and parsed.name == item['name'])
        require(canonical(parsed.phcm_envelope) == canonical(dict(calls=[item])))
        require(canonical(parsed.args) == canonical(item['arguments']))
        refs.append(parsed.ref(task_id))
    call_ids = tuple(ref.call_id for ref in refs)
    require(len(set(call_ids)) == len(batch) and all(map(issuer._identifier, call_ids)))

    def identity():
        ids = ex.tool_hook_ids(agent, task_id, None)
        del ids['tool_call_id']
        return ids, adapter._snapshot_catalog((agent.valid_tool_names, agent.enabled_toolsets, agent.disabled_toolsets))

    ids, catalog = identity()
    key, current = route.bind((ids['session_id'], task_id, ids['turn_id']), catalog)
    from . import route_admission
    store = _BatchStore(route_admission.admit(change_store(), key, call_ids, request))
    rules = core.strict_json(route.snapshot.decode())['mutations']
    rule = batch_preflight._rule(items[0]['name'], items[0]['arguments'], rules)
    creating = rule['kind'] == 'create'
    contract = rule.get('contract')
    scope = dict(zip(adapter._catalog[1:], map(list, catalog[1:])))
    run = uuid.uuid4().hex
    operations = [ordinary.operation_key(key, dict(write=s['name'], arguments=s['arguments'])) for s in items]
    registered = {}
    lookups = {}
    verified = set()

    def check_scope():
        intact()
        require(not agent._interrupt_requested and not getattr(agent, '_incremental_persistence_failed', False))
        require(identity() == (ids, catalog) and tuple(ex._pairing_tool_call_id(tc) for tc in batch) == call_ids)
        require(core.encode(policy(), 262144) == route.snapshot)
        require('ph_code_mode' in calls._select_tool_names(**scope, quiet_mode=True))
        require(all(calls.registry.get_entry(n) is entry for n, entry in registered.items()))
        current()

    def fresh():
        check_scope()
        if contract:
            contract.pin(scope, registered)

    def validate(name, args, writing):
        entry = calls.registry.get_entry(name)
        require(entry and not entry.is_async and registered.setdefault(name, entry) is entry)
        changes.validate(name, args, scope, writing)

    def event(i, tool, status='failed'):
        return dict(run=run, step=i + 1, tool=tool, operation=operations[i], status=status)

    def audit(i, status):
        journal.record(event(i, refs[i].name, status), 'verification')
        if status == 'verified':
            verified.add(i)

    # Only the coordinator calls this boundary, after audit AND ledger
    # finalization, before admitting the next claim. Workers use fresh alone.
    flushed = 0
    def checkpoint():
        nonlocal flushed
        while flushed in verified and flushed + 1 < len(refs):
            publish(flushed, dict(status='pending' if creating else 'verified'))
            flushed += 1
        fresh()

    for i, item in enumerate(items):
        args = item['arguments']
        if contract:
            require(item['name'] == contract.write.name)
            if not creating:
                lookups[canonical(args[contract.write.arg])] = i
        elif 'id' in args or 'task_id' in args:
            lookups[canonical(args.get('id', args.get('task_id')))] = i

    def readback(method, lookup):
        target = canonical(lookup[contract.read.arg] if contract else lookup.get('id', lookup.get('task_id')))
        i = lookups.get(target, len(verified))
        record = event(i, method)
        journal.record(record, 'intent')
        try:
            def check():
                validate(method, lookup, False)
                fresh()
            check()
            with calls.phcm_guard(method, lookup, check) as guard:
                raw = guard.verify(calls.handle_function_call('tool_call', dict(calls=[dict(name=method, arguments=lookup)]),
                    **ids, **scope, enabled_tools=list(catalog[0]), tool_call_id='phcm_' + uuid.uuid4().hex))
            require(type(raw) is str and len(raw.encode()) <= 262144)
            if contract:
                obj = contract.record(method, lookup, raw)
            else:
                result = changes.clean(core.strict_json(raw))
                if method == 'upservice_tasks':
                    require(result.get('success') is True)
                obj = changes.clean(result['result'])
            record['status'] = 'ok'
            return obj
        finally:
            journal.record(record, 'outcome')

    @contextmanager
    def dispatch_scope(i):
        fresh()
        require(i not in ran and adapter._child.get() is None)
        ref = refs[i]
        record = event(i, ref.name)
        journal.record(record, 'intent')
        try:
            # Close the child before handing back its reply. Keep the audit
            # open only through durable acknowledgement, never through GET.
            yield dispatch(i, ref, record)
        finally:
            journal.record(record, 'outcome')

    def dispatch(i, ref, record):
        child = _Child(route, ids, catalog, ref, fresh, store.fd)
        token = adapter._child.set(child)
        try:
            with calls.phcm_observe(lambda *_: adapter._blocked):
                dispatch = ex._resolve_sequential_dispatch(agent, ref, messages)
                require(dispatch.transform_applied)
                managed, duration = ex._run_sequential_call(agent, dispatch, ref, scope_block=None,
                    messages=messages, remaining_calls=(), display_index=i + 1, tool_start_time=time.time())
            ran[i] = ref, managed, duration
            if child.open and type(managed.result) is str:
                # Only carry the adapter's fixed refusal projections across
                # this boundary. A pending approval is not a stock denial.
                for status in ordinary_batch.REFUSALS:
                    if managed.result == ordinary._incomplete(status):
                        return canonical(dict(status=status))
                if managed.blocked:
                    # Stock scope, guardrail or pre-hook refusal before proceed.
                    return canonical(dict(denied=True))
            require(type(child.raw) is str and child.raw == managed.result and not managed.blocked)
            record['status'] = 'ok'
            return child.raw
        finally:
            child.close()
            adapter._child.reset(token)

    # Check the schema pair inside the coordinator, after it has loaded any
    # earlier claims, but before even the first preflight read. Otherwise a
    # drifted registration on replay would look like an untouched batch.
    check_scope()
    return ordinary_batch.run(key, store, request, rules, validate=validate, fresh=checkpoint,
                              readback=readback, dispatch_scope=dispatch_scope, audit=audit, progress=progress)
