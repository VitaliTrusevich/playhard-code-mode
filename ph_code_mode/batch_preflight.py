"""Private stock-envelope preflight. No dispatch, claims or grants."""
import re

from . import changes, core, issuer, ordinary_contract
from .core import require


def _copy(value, cap=262144):
    require(issuer._json_value(value))
    return core.strict_json(core.encode(value, cap).decode())


def _rule(name, args, rules):
    rule = rules.get(name)
    require(type(rule) is dict)
    contract = ordinary_contract.parse(name, rule)
    if contract:
        return dict(kind=rule['kind'], read=contract.read.name, contract=contract)
    if name == 'upservice_tasks' and set(rule) == {'actions'}:
        actions = rule['actions']
        action = args.get('action')
        require(type(actions) is dict and actions.keys() <= {'create', 'update'})
        require(type(action) is str and action in actions)
        rule = dict(kind=action, read=name, fields=actions[action])
    require(set(rule) == {'kind', 'read', 'fields'})
    fields = rule['fields']
    require(type(fields) is list and all(map(issuer._identifier, fields)))
    return rule


def _prepare(item, rules):
    require(type(item) is dict and set(item) == {'name', 'arguments'})
    name, args = item['name'], item['arguments']
    require(issuer._identifier(name) and type(args) is dict)
    core.encode(args, 4096)
    rule = _rule(name, args, rules)
    if 'contract' in rule:
        return rule, *rule['contract'].prepare(args)
    kind, read = rule['kind'], rule['read']
    require(kind in ('create', 'update'))
    updating = kind == 'update'
    native = name == 'upservice_tasks'
    if native:
        keys = {'action', 'task_id', 'data'} if updating else {'action', 'data'}
        require(read == name and set(args) == keys and args['action'] == kind)
        fields = args['data']
        target = args.get('task_id', 1)
        lookup = dict(action='get', task_id=target)
    else:
        parts = name.split('__')
        require(len(parts) == 3 and parts[0] == 'mcp' and parts[2] == kind)
        require(re.fullmatch(r'[a-zA-Z0-9_-]+', parts[1]) and read == f'mcp__{parts[1]}__get')
        fields = args.copy()
        target = fields.pop('id', None) if updating else 1
        lookup = dict(id=target)
    require((type(target) is int and target > 0) or issuer._identifier(target))
    require(type(fields) is dict and fields and 'id' not in fields and fields.keys() <= set(rule['fields']))
    change = dict(operation=name, after=fields)
    if updating:
        change['target'] = target
    return rule, change, lookup


def _check(result):
    require(result is None or result is True)


def _validate(validate, name, args, writing):
    detached = _copy(args, 4096)
    _check(validate(name, detached, writing))
    require(issuer._json_value(detached) and changes.canonical(detached) == changes.canonical(args))


def build(request, rules, *, validate, readback, fresh) -> tuple[str, ...]:
    """Return canonical steps in stock order, or raise without returning a prefix.

    Pass policy['mutations'] and trusted scope-bound callbacks: validate(name,
    args, writing) and fresh() return None/True on success; readback(name, lookup) guards
    a read and unwraps its record. Only legacy creates probe ID 1.
    Explicit CREATE pairs require fresh() to pin both endpoints.
    Separate reads do not guarantee atomicity or authorize subsequent writes.
    """
    require(type(request) is dict and set(request) == {'calls'})
    require(type(request['calls']) is list and 1 <= len(request['calls']) <= 64)
    items, rules = _copy(request)['calls'], _copy(rules)
    require(type(rules) is dict)
    pending = [_prepare(item, rules) for item in items]
    rule = pending[0][0]
    name = items[0]['name']
    require(all(r == rule and c['operation'] == name for r, c, _ in pending))
    identities = {changes.canonical(c.get('target', c['after'])) for _, c, _ in pending}
    require(len(identities) == len(items))

    # Finish admission of the entire envelope before the first snapshot.
    for item, (_, _, lookup) in zip(items, pending):
        _check(fresh())
        _validate(validate, name, item['arguments'], True)
        # Assigned-ID contracts prove the entire lookup domain at parse
        # time; fresh pins both endpoints. Validate actual receipts below.
        if lookup is not None:
            _validate(validate, rule['read'], lookup, False)
    steps = []
    for item, (_, change, lookup) in zip(items, pending):
        if 'target' in change:
            _check(fresh())
            bound = lookup.copy()
            record = changes.clean(_copy(readback(rule['read'], bound)))
            _check(fresh())
            require(changes.canonical(bound) == changes.canonical(lookup))
            require(changes.canonical(record.get('id')) == changes.canonical(change['target']))
            require(change['after'].keys() <= record.keys())
            change['before'] = {key: record[key] for key in change['after']}
        step = rule['contract'].step(change) if 'contract' in rule else issuer._step(change, {name: rule})
        require(changes.canonical(step['arguments']) == changes.canonical(item['arguments']))
        steps.append(changes.canonical(step))
    _check(fresh())
    return tuple(steps)
