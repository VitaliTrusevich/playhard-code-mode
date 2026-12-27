"""Private host entry for one deferred call, never a tool or a permission grant.

This pin's execution middleware receives IDs but NOT the session catalog or
bridge payload. The outer host supplies these before coercion, together with
a single-use continuation of the stock call. The outer observer denies a
missing/skipped middleware. Neither hook enforces policy outside this path.
"""
from contextlib import ExitStack
from contextvars import ContextVar
import uuid

from . import changes, core, issuer, ordinary, ordinary_contract, upservice
from .core import require

_current = ContextVar('phcm_stock', default=None)
_child = ContextVar('phcm_batch_child', default=None)
_catalog = ('enabled_tools', 'enabled_toolsets', 'disabled_toolsets')
_blocked = '{"error":"blocked_or_incomplete","complete":false}'


def _readback_evidence(route, name, fields, *, dispatched=False):
    """For final matches only. Write permission alone never releases values."""
    evidence = dict(readback_matched_fields=sorted(fields))
    if name == 'upservice_tasks':
        evidence.update(verified=True, verification='GET readback and field comparison')
        title = fields.get('title')
        if (dispatched is True and type(title) is str and 2 <= len(title) <= 512 and title.isprintable()
                and core.strict_json(route.snapshot.decode()).get('ordinary_upservice_titles') is True):
            evidence['title'] = title
    return evidence


def _snapshot_catalog(scope):
    require(all(type(names) in (tuple, list, set, frozenset) for names in scope))
    return tuple(tuple(sorted(names)) if type(names) in (set, frozenset) else tuple(names)
                 for names in scope)


class Route:
    def __init__(self, ctx, config, tool):
        from . import ingress
        self.ctx, self.tool = ctx, tool
        self.names = frozenset(config['mutations'])
        self.upservice_title_only = config.get('upservice_title_only') is True
        self.handles = ExitStack()
        try:
            ingress.register_ordinary(self, config)
            self.lease = ctx._track('phcm', 'ordinary', self.close)
            ctx._manager._phcm_ordinary = self
        except Exception:
            self.close()
            raise

    def register_hook(self, kind, callback):
        self.handles.callback(self.ctx.register_hook(kind, callback).dispose)

    def register_middleware(self, kind, callback):
        self.bind, self.snapshot = callback.ordinary_binding
        self.handles.callback(self.ctx.register_middleware(kind, callback).dispose)

    def batch(self, group, children):
        from .stock_executor import prepare
        return prepare(self, None if self.upservice_title_only else group, children)

    def close(self):
        if getattr(self.ctx._manager, '_phcm_ordinary', None) is self:
            self.ctx._manager._phcm_ordinary = None
        self.handles.close()

    def current(self):
        require(self.tool.active and self.lease.active and self.ctx._manager._phcm_ordinary is self)

    def protected(self, request):
        # Inspect the entire envelope before the bridge can execute any item.
        require(type(request) is dict)
        if 'calls' in request:
            require(set(request) == {'calls'} and type(request['calls']) is list)
            items = request['calls']
        else:
            # Classify only; never rewrite a legacy write into a valid dispatch.
            require(set(request) == {'name', 'arguments'})
            items = (request,)
        for item in items:
            require(type(item) is dict and type(item.get('name')) is str)
            name = item['name'].strip()  # Match the pinned bridge's name normalization.
            if name not in self.names:
                continue
            args = item.get('arguments')
            if (name == upservice.NAME and self.upservice_title_only
                    and (type(args) is not dict or args.get('action') not in upservice.READ_ACTIONS)):
                return True
            if name != 'upservice_tasks' or type(args) is not dict or args.get('action') in ('create', 'update'):
                return True
        return False

    def allows_upservice_title(self, args):
        # Use the binding owned by this registered route and this plugin namespace.
        self.current()
        binding = _current.get()
        if not (self.upservice_title_only and upservice.matches_user_rename(args) and binding
                and binding['route'] is self and binding['name'] == upservice.NAME
                and binding['original'] == changes.canonical(args)):
            return False
        from . import policy
        return core.encode(policy(), 262144) == self.snapshot

    def permits(self, function_name, function_args, tool_call_id, **kwargs):
        try:
            if not self.protected({'calls': [{'name': function_name, 'arguments': function_args}]}):
                return True
            binding = _current.get()
            require(binding['route'] is self and binding['name'] == function_name
                    and binding['call_id'] == tool_call_id and 'result' not in binding)
            if function_name == upservice.NAME and self.upservice_title_only:
                require(self.allows_upservice_title(function_args))
            final = _snapshot_catalog(tuple(kwargs[k] for k in _catalog))
            require(all(len(a) == len(b) and set(a) == set(b) for a, b in zip(final, binding['catalog'])))
            require(all(kwargs[k] == value for k, value in binding['ids'].items()))
            return True
        except Exception:
            return False

    def __call__(self, request, **kwargs):
        self.current()
        return dispatch(request, **kwargs)


def dispatch(request, *, proceed, session_id, task_id, turn_id, tool_call_id, enabled_tools,
             enabled_toolsets, disabled_toolsets, conversation_id, api_request_id, user_task=None,
             skip_pre_tool_call_hook=False, skip_tool_request_middleware=False, skip_tool_execution_middleware=False,
             tool_request_middleware_trace=None, stock_blocked=None):
    from tools import calls
    stack = ExitStack()
    try:
        require(_current.get() is None and issuer._json_value(request))
        require(set(request) == {'calls'} and type(request['calls']) is list)
        item, = request['calls']
        require(set(item) == {'name', 'arguments'} and type(item['arguments']) is dict)
        require(type(item['name']) is str)
        require(issuer._identifier(tool_call_id))
        scope = (enabled_tools, enabled_toolsets, disabled_toolsets)
        catalog = _snapshot_catalog(scope)
        ids = dict(session_id=session_id, task_id=task_id, turn_id=turn_id,
                   conversation_id=conversation_id, api_request_id=api_request_id)
        original = changes.canonical(item['arguments'])
        from hermes_cli.plugins import get_plugin_manager
        route = get_plugin_manager()._phcm_ordinary
        route.current()
        name = item['name']
        require(name in route.names)
        if name == upservice.NAME and route.upservice_title_only:
            require(upservice.matches_user_rename(item['arguments']))
        rules = core.strict_json(route.snapshot.decode())['mutations']
        contract = ordinary_contract.parse(name, rules[name])
        if name != 'upservice_tasks' and not (name.startswith('mcp__') and name.endswith(('__update', '__create'))):
            require(contract)
        binding = dict(name=item['name'], original=original, catalog=catalog, ids=ids, call_id=tool_call_id,
                       route=route, scope=scope)
        if _child.get() is None:
            from . import change_store, route_admission
            key, current = route.bind((session_id, task_id, turn_id), catalog)
            binding['event'] = key, current
            try:
                store = stack.enter_context(route_admission.singleton(change_store(), key, tool_call_id, request))
            except route_admission.RouteBusy:
                return '{"status":"busy"}'
            binding['store'] = store
            operation = ordinary.operation_key(key, dict(write=name, arguments=item['arguments']))
            contract_item = dict(name=name, arguments=core.strict_json(original)) if contract else None

            def stop(status=None):
                from . import journal
                outcome = route_admission.singleton_stop(store, key, operation, status,
                                                         contract_item=contract_item, rules=rules)
                if outcome is not None:
                    journal.record(dict(run=uuid.uuid4().hex, step=1, operation=operation,
                                        tool=name, status=outcome), 'verification')
                    return ordinary._incomplete(outcome)

            replay = stop()
            if replay is not None:
                return replay
        token = _current.set(binding)
        try:
            with calls.phcm_observe(lambda *_: _blocked):
                try:
                    result = proceed()
                except Exception:
                    if 'result' not in binding and 'event' in binding:
                        return stop('unknown')
                    raise
                if 'result' not in binding:
                    # The stock flag is host evidence. Without it, accept
                    # only the explicit refusal reply contract, never prose,
                    # receipts or synthetic success without the observer.
                    from .ordinary_batch import _reply, REFUSALS
                    if stock_blocked is not None and stock_blocked() is True:
                        status = 'denied'
                    else:
                        try:
                            parsed = _reply(result, False, False)
                        except Exception:
                            parsed = None
                        status = parsed if parsed in REFUSALS else 'unknown'
                    # The batch already holds a claim; a singleton stopped
                    # before its observer needs its own durable replay fence.
                    return stop(status) if 'event' in binding else ordinary._incomplete(status)
                if result != binding['result']:
                    return '{"status":"unknown"}'
                # Only the single-write observer can supply this projection.
                # Leave the stock handler, hooks and batch child replies intact.
                if 'update' in binding and result == '{"status":"verified"}':
                    evidence = _readback_evidence(route, binding['name'], binding['update'],
                                                  dispatched=binding.get('dispatched'))
                    return changes.canonical(dict(status='verified', id=binding['target'], **evidence))
                if 'create' in binding:
                    receipt = core.strict_json(result)
                    if (type(receipt) is dict and set(receipt) == {'id', 'status'}
                            and receipt['status'] == 'verified' and type(receipt['id']) is int):
                        evidence = _readback_evidence(route, binding['name'], binding['create'],
                                                      dispatched=binding.get('dispatched'))
                        if 'title' in evidence or binding['name'] != 'upservice_tasks':
                            return changes.canonical(dict(receipt, **evidence))
                return result
        finally:
            binding.clear()  # revoke contexts copied during dispatch
            _current.reset(token)
    except Exception:
        return _blocked
    finally:
        stack.close()


def _snapshot(key, store, name, payload, read, lookup, fields, target, readback, fresh):
    """Obtain a guarded pre-image. A no-op is not evidence of a write."""
    from . import journal
    operation = ordinary.operation_key(key, dict(write=name, arguments=payload))
    event = dict(run=uuid.uuid4().hex, step=1, operation=operation, tool=read, status='failed')
    with store.batch(key):
        journal.record(event, 'intent')
        try:
            record = readback(read, lookup)
            fresh()
            require(changes.canonical(record['id']) == changes.canonical(target))
            before = {k: record[k] for k in fields}
            event['status'] = 'ok'
        finally:
            journal.record(event, 'outcome')
        if changes.canonical(before) != changes.canonical(fields):
            return before
        # No pre-image to reconstruct on replay. Never infer a successful
        # update from a matching record after a refusal or lost response.
        require(store.status(operation) == 'verified')
        journal.record(dict(event, tool=name, status='verified'), 'verification')
        return None


def middleware(bind, config):
    from tools import calls
    snapshot = core.encode(config, 262144)
    rules = core.strict_json(snapshot.decode())['mutations']
    require(type(rules) is dict)

    def execute(next_call, tool_name, args, original_args, session_id, task_id, turn_id, tool_call_id,
                conversation_id='', api_request_id=''):
        # Never raise on an admission error: Hermes skips a middleware that
        # throws before next_call. Guarded reads and approved plans have their
        # own final-handler guard and must not enter this observer recursively.
        try:
            if tool_name not in rules or calls._phcm_active.get() is not None:
                return next_call()
            binding = _current.get()
            native_reads = upservice.READ_ACTIONS if config.get('upservice_title_only') is True else None
            if binding is None and tool_name == upservice.NAME:
                def read_only(args):
                    action = args.get('action')
                    return action in native_reads if native_reads is not None else action not in ('create', 'update')

                require(read_only(original_args))
                def passthrough(actual, detached, proceed):
                    require(actual == tool_name and read_only(detached))
                    return proceed()
                with calls.phcm_observe(passthrough):
                    return next_call()
            name, original = binding['name'], binding['original']
            catalog, ids = binding['catalog'], binding['ids']
            require(name == tool_name and binding['call_id'] == tool_call_id)
            turn = session_id, task_id, turn_id
            require(turn == (ids['session_id'], ids['task_id'], ids['turn_id']))
            require((conversation_id, api_request_id) == (ids['conversation_id'] or '', ids['api_request_id'] or ''))
            require(issuer._json_value(args) and issuer._json_value(original_args))
            require(changes.canonical(args) == changes.canonical(original_args) == original)
            child = _child.get()
            if child is None:
                key, current = binding['event']
                current()
            else:
                require(child.route is binding['route'] and child.catalog == catalog
                        and child.ids == ids and child.call_id == tool_call_id)
                current = child.fresh
            scope = dict(zip(_catalog[1:], map(list, catalog[1:])))
            require('ph_code_mode' in calls._select_tool_names(**scope, quiet_mode=True))
            entry = calls.registry.get_entry(name)
            require(entry and not entry.is_async)
            rule = rules[name]
            if name == 'upservice_tasks' and type(rule) is dict and set(rule) == {'actions'}:
                actions = rule['actions']
                require(type(actions) is dict and set(actions) <= {'create', 'update'})
                action = original_args['action']
                require(action in actions)
                rule = dict(kind=action, read=name, fields=actions[action])
            contract = ordinary_contract.parse(name, rule)
            registered = {name: entry}
            read = contract.read.name if contract else rule['read']
            payload = core.strict_json(original)

            def fresh():
                from . import policy
                binding['route'].current()
                require(_snapshot_catalog(binding['scope']) == catalog)
                require(_current.get() is binding and binding.get('call_id') == tool_call_id)
                require(core.encode(policy(), 262144) == snapshot)
                require('ph_code_mode' in calls._select_tool_names(**scope, quiet_mode=True))
                require(calls.registry.get_entry(name) is entry)
                changes.validate(name, payload, scope, True)
                if contract:
                    contract.pin(scope, registered)
                current()

            def readback(method, lookup):
                require(method == read)
                def check():
                    changes.validate(method, lookup, scope, False)
                    fresh()
                check()
                with calls.phcm_guard(method, lookup, check) as guard:
                    raw = guard.verify(calls.handle_function_call('tool_call', dict(calls=[dict(name=method, arguments=lookup)]),
                        **ids, **scope, enabled_tools=list(catalog[0]), tool_call_id='phcm_' + uuid.uuid4().hex))
                require(type(raw) is str and len(raw.encode()) <= 262144)
                if contract:
                    return contract.record(method, lookup, raw)
                result = changes.clean(core.strict_json(raw))
                if method == 'upservice_tasks':
                    require(result.get('success') is True)
                return changes.clean(result['result'])

            def observe(actual, detached, proceed):
                require(actual == name and issuer._json_value(detached) and changes.canonical(detached) == original)
                fresh()
                if child is not None:
                    return child.send(actual, detached, proceed)
                if contract:
                    change, _ = contract.prepare(payload)
                    if 'target' in change:
                        binding['target'], binding['update'] = change['target'], change['after']
                    else:
                        binding['create'] = change['after']
                    def validate(method, args, writing):
                        require(method == (name if writing else read))
                        changes.validate(method, args, scope, writing)
                    return ordinary.observe_contract(key, binding['store'], name, payload, rules,
                                                     fresh, validate, readback, proceed)
                native = name == 'upservice_tasks'
                fields = (payload['data'] if native else payload).copy()
                require(type(rule['fields']) is list and all(map(issuer._identifier, rule['fields'])))
                store = binding['store']
                change = dict(operation=name, after=fields)
                if rule['kind'] == 'update':
                    target = payload['task_id'] if native else fields.pop('id')
                    require(type(target) is int and target > 0 or issuer._identifier(target))
                    require(fields and 'id' not in fields and fields.keys() <= set(rule['fields']))
                    if native:
                        require(read == name and set(payload) == {'action', 'task_id', 'data'}
                                and payload['action'] == 'update')
                    else:
                        require(name.endswith('__update') and read == name[:-6] + 'get')
                    lookup = dict(action='get', task_id=target) if native else dict(id=target)
                    before = _snapshot(key, store, name, payload, read, lookup, fields, target, readback, fresh)
                    binding['target'], binding['update'] = target, fields.copy()
                    if before is None:
                        return '{"status":"verified"}'
                    change.update(target=target, before=before)
                else:
                    changes.validate(read, dict(action='get', task_id=1) if native else dict(id=1), scope, False)
                    if native:
                        binding['create'] = fields.copy()
                step = issuer._step(change, {name: rule})
                require(changes.canonical(step['arguments']) == original)
                # Reconciliation can verify a receipt without entering the
                # current stock write continuation. Never disclose its title.
                def send():
                    from .selection_freshness import before_write
                    before_write(tool_call_id, actual, detached, fresh)
                    result = proceed()
                    binding['dispatched'] = True
                    return result
                return ordinary.observe(key, store, step, fresh, readback, name, detached, send)

            def once(actual, detached, proceed):
                require('result' not in binding)
                binding['result'] = _blocked
                try:
                    binding['result'] = observe(actual, detached, proceed)
                except Exception:
                    return _blocked
                return binding['result']

            with calls.phcm_observe(once):
                return next_call()
        except Exception:
            return _blocked

    execute.ordinary_binding = bind, snapshot
    return execute
