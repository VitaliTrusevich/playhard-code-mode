"""Trusted broker: policy, authorization, projection and bounded IPC."""
import os
import selectors
import subprocess
import json
import math
from pathlib import Path
import re
import threading
import time
import uuid
from collections import Counter
from concurrent.futures import Future
from contextvars import ContextVar, copy_context

from jsonschema import Draft202012Validator as Validator

from . import contracts, journal


def require(ok, reason='invalid'):
    if not ok:
        raise ValueError(reason)


def encode(obj, cap=65536):
    data = json.dumps(obj, allow_nan=False, separators=(',', ':')).encode('ascii')
    require(len(data) <= cap, 'size')
    return data


def valid_rule(rule):
    if not isinstance(rule, dict) or rule.get('read_only') is not True:
        return False
    schema = rule.get('args')
    if not isinstance(schema, dict) or schema.get('type') != 'object' or schema.get('additionalProperties') is not False:
        return False
    return all(isinstance(v, list) and v and all(type(k) is str and k for k in v)
               for v in (rule.get('fields'), rule.get('path')))


def _lookup(name, rule, parameters):
    """Only a trusted rule can opt in. Pin the full advertised input schema."""
    require('paging' not in rule)
    spec = rule['response_contract']
    require(type(spec) is dict and set(spec) == {
        'version', 'tool', 'id_arg', 'id_field', 'id_type', 'fields'})
    require(type(spec['fields']) is dict and spec['tool'] == name)
    contract = contracts.ResponseContract(
        spec['version'], spec['tool'], tuple(rule['path']), spec['id_field'],
        spec['id_type'], tuple(spec['fields'].items()), json_result=rule.get('json_result', False))
    require(set(rule['fields']) <= {'id', *spec['fields']})
    schema = rule['args']
    arg = spec['id_arg']
    properties = schema.get('properties')
    require(type(arg) is str and arg and type(properties) is dict and
            type(schema.get('required')) is list and arg in schema['required'] and
            type(properties.get(arg)) is dict and properties[arg].get('type') ==
            ('integer' if contract.id_type == 'int' else 'string'))
    # Python dict equality would conflate true, 1 and 1.0.
    require(json.dumps(schema, sort_keys=True, allow_nan=False) ==
            json.dumps(parameters, sort_keys=True, allow_nan=False))
    return contract, arg


def catalog(defs, granted, rules):
    items = [d.get('function', d) for d in defs]
    counts = Counter(d.get('name') for d in items)
    result = {}
    for item in items:
        name = item.get('name', '')
        if counts[name] != 1 or name not in granted or not valid_rule(rules.get(name)):
            continue
        if name != 'upservice_tasks' and not re.fullmatch('mcp__[a-zA-Z0-9_-]+__[a-zA-Z0-9_-]+', name):
            continue
        if isinstance(item.get('parameters'), dict):
            if 'response_contract' in rules[name]:
                try:
                    _lookup(name, rules[name], item['parameters'])
                except (TypeError, ValueError, RecursionError):
                    continue
            result[name] = item['parameters']
    return result


def authorize(name, args, available, rules):
    require(name in available and valid_rule(rules.get(name)), 'denied')
    require(type(args) is dict)
    encode(args, 4096)
    for schema in (rules[name]['args'], available[name]):
        raw = encode(schema, 32768)
        require(not any(k in raw for k in (b'"$ref"', b'"$dynamicRef"', b'"$recursiveRef"', b'"$schema"')
                        if k != b'"$schema"' or raw.count(k) > int('$schema' in schema)), 'reference')
        require(Validator(schema).is_valid(args), 'arguments')
    if name == 'upservice_tasks':
        require(args.get('action') in ('get', 'list') and 'data' not in args, 'denied')
    if 'response_contract' in rules[name]:
        contract, arg = _lookup(name, rules[name], available[name])
        require(arg in args)
        contract.check_target(args[arg])
        return contract, args[arg]


def strict_json(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate')
        return obj
    def finite(token):
        value = float(token)
        require(math.isfinite(value), 'nonfinite')
        return value

    return json.loads(raw, object_pairs_hook=unique, parse_float=finite, parse_constant=finite)


def project(data, rule):
    require('response_contract' not in rule, 'original_response_required')
    if rule.get('json_result') is True:
        require(rule['path'][0] == 'result' and type(data.get('result')) is str, 'shape')
        data = dict(data, result=strict_json(data['result']))
    parents = []
    for key in rule['path']:
        require(type(data) is dict and key in data, 'shape')
        parents.append(data)
        if isinstance(data.get('meta'), dict):
            parents.append(data['meta'])
        data = data[key]
    require(type(data) is list and len(data) <= 500, 'shape')
    check_complete(parents, len(data))
    return _select(data, rule['fields'])


def check_complete(parents, size):
    flags = ('next_offset', 'nextOffset', 'next', 'next_cursor', 'nextCursor', 'has_more', 'hasMore', 'truncated',
             'error', 'errors', 'isError', 'refusal', 'partial', 'next_page_token', 'preview_truncated')
    for obj in parents:
        require(not any(obj.get(k) for k in flags), 'partial')
        require(all(obj.get(k, True) is True for k in ('success', 'ok', 'complete')), 'error')
        require(all(obj.get(k) is None for k in ('next_offset','nextOffset')), 'partial')
        for k in ('count', 'total', 'total_count', 'result_count'):
            if k in obj:
                require(type(obj[k]) is int and obj[k] == size, 'partial')


def _select(data, fields):
    result = []
    for row in data:
        require(type(row) is dict and all(k in row for k in fields), 'shape')
        selected = {k: row[k] for k in fields}
        require(all(type(v) in (str, int, bool, type(None)) and len(str(v)) <= 128
                    for v in selected.values()), 'field')
        result.append(selected)
    encode(result)
    return result


_dispatch_slot = threading.BoundedSemaphore(1)
_dispatch_deadline = ContextVar('phcm_dispatch_deadline', default=None)


def check_dispatch_deadline():
    deadline = _dispatch_deadline.get()
    require(deadline is None or time.monotonic() < deadline, 'timeout')


class Broker:
    def __init__(self, current, rules, dispatch, audit, limit=8):
        self.current, self.rules = current, rules
        self.dispatch, self.audit = dispatch, audit
        self.limit, self.trace = min(8, limit), []
        self.run_id = uuid.uuid4().hex
        self.deadline = time.monotonic() + 30

    def remaining(self):
        seconds = self.deadline - time.monotonic()
        require(seconds > 0, 'timeout')
        return seconds

    def _dispatch(self, name, args):
        deadline = self.deadline
        result = Future()

        def invoke():
            try:
                _dispatch_deadline.set(deadline)
                check_dispatch_deadline()
                result.set_result(self.dispatch(name, args))
            except BaseException as exc:
                result.set_exception(exc)
            finally:
                # Only the worker can release a started call, even after timeout.
                _dispatch_slot.release()

        thread = threading.Thread(target=copy_context().run, args=(invoke,),
                                  name='phcm-dispatch', daemon=True)
        require(_dispatch_slot.acquire(blocking=False), 'busy')
        try:
            thread.start()
        except BaseException:
            _dispatch_slot.release()
            raise
        thread.join(self.remaining())
        require(not thread.is_alive(), 'timeout')
        return result.result(timeout=0)

    def project_response(self, name, args, data):
        rule = self.rules[name]
        if rule.get('automatic_read') is True:
            from . import discovery
            return discovery.project(data)
        return project(data, rule)

    def __call__(self, name, args, *, projection=None):
        start = time.monotonic()
        event = dict(run=self.run_id, step=len(self.trace)+1, status='failed', tool='denied')
        recorded = False
        try:
            try:
                self.remaining()
                require(len(self.trace) < self.limit, 'limit')
                lookup = authorize(name, args, self.current(), self.rules)
                rule = self.rules[name]
                if lookup:
                    require(projection is None)
                    contract, expected_id = lookup
                    fields = tuple(rule['fields'])
                cap = rule.get('response_bytes', 262144)
                require(type(cap) is int and 0 < cap <= 1048576, 'response_budget')
                event['tool'] = name
            finally:
                # Denials use a fixed label, never a caller-supplied name.
                journal.record(event, 'intent')
                recorded = True
            self.remaining()
            raw = self._dispatch(name, args)
            self.remaining()
            require(type(raw) is str and len(raw.encode()) <= cap, 'response')
            if lookup:
                record = contracts.decode(contract, name, raw, expected_id=expected_id)
                rows = _select([record], fields)
            else:
                rows = (projection or self.project_response)(name, args, strict_json(raw))
            event.update(status='ok', rows=len(rows), input_bytes=len(raw.encode()))
            return rows
        finally:
            event['ms'] = round((time.monotonic()-start)*1000)
            try:
                if recorded:
                    journal.record(event, 'outcome')
            except Exception:
                event.update(status='failed')
                event.pop('rows', None)
                event.pop('input_bytes', None)
                raise
            finally:
                self.trace.append(event)
                self.audit(event.copy())


def metrics(rule):
    if 'paging' in rule:
        if 'sum' not in rule['paging']:
            return ['count']
        return ['count','sum'] + (['report'] if 'report' in rule['paging'] else [])
    return ['count'] if type(rule.get('fixed')) is dict else []


def auto(broker, name, metric):
    rule = broker.rules[name]
    require(metric in metrics(rule), 'metric')
    if 'paging' not in rule:
        rows = broker(name, rule['fixed'])
        return dict(route='direct', value=len(rows), sources=broker.trace, untrusted_data=True)
    if metric == 'report':
        return dict(_pages(broker, name, True, report=True), route='page_report')
    if metric == 'sum':
        return dict(page_sum(broker, name), route='page_sum')
    return dict(page_count(broker, name), route='page_count')


def page_count(broker, name):
    return _pages(broker, name, False)


def page_sum(broker, name):
    return _pages(broker, name, True)


def _minor(value, scale):
    require(type(value) in (str,int) and re.fullmatch(r'-?[0-9]{1,24}(?:\.[0-9]{1,6})?', str(value)), 'amount')
    whole, _, frac = str(value).partition('.')
    require(len(frac) <= scale, 'precision')
    return int(whole + frac.ljust(scale,'0'))


def _format(value, scale):
    digits = str(abs(value)).zfill(scale+1)
    text = digits[:-scale]+'.'+digits[-scale:] if scale else digits
    return ('-' if value < 0 else '') + text


def _summary(count, plan, actual, scale):
    def fmt(x):
        return _format(x, scale) if count else None
    # Round once, nearest minor unit, ties away from zero.
    mean = (2*abs(actual)+count)//(2*count) if count else 0
    return dict(count=count, plan=fmt(plan), actual=fmt(actual), delta=fmt(actual-plan),
                mean=fmt(-mean if actual < 0 else mean))


def _pages(broker, name, summing, *, report=False):
    """Fixed offset contract. Only page counts or integer subtotals enter the sandbox."""
    rule = broker.rules[name]
    cfg = rule['paging']
    size, key, fixed = cfg['size'], cfg['key'], cfg['fixed']
    if summing:
        spec = cfg['sum']
        field, unit_field, unit, scale = (spec[k] for k in ('field','unit_field','unit','scale'))
        require(type(scale) is int and 0 <= scale <= 6 and type(unit) is str and unit.strip())
        require(len({field,unit_field,key}) == 3 and {field,unit_field} <= set(rule['fields']))
    groups = {}
    if report:
        plan, group = (cfg['report'][k] for k in ('plan','group'))
        require(len({plan,group,key,field,unit_field}) == 5 and {plan,group} <= set(rule['fields']))
    subtotals = []
    require(type(size) is int and 1 <= size <= 500 and key in rule['fields'])
    require(type(fixed) is dict and not {'offset', 'limit'}.intersection(fixed))
    seen = set()
    total = None

    def project_page(tool, args, data):
        nonlocal total
        if rule.get('json_result') is True:
            require(rule['path'][0] == 'result' and type(data.get('result')) is str)
            data = dict(data, result=strict_json(data['result']))
        obj = data
        for k in rule['path'][:-1]:
            require(type(obj) is dict)
            obj = obj[k]
        require(type(obj) is dict and 'total' in obj and 'next_offset' in obj)
        n = obj.pop('total')
        nxt = obj.pop('next_offset')
        require(type(n) is int and 0 <= n <= size * broker.limit and total in (None,n), 'total')
        total = n
        rows = project(data, dict(rule,json_result=False))
        end = len(seen) + len(rows)
        require(len(rows) == min(size, n-len(seen)), 'short page')
        require((end == n and nxt is None) or (end < n and type(nxt) is int and nxt == end), 'offset')
        for row in rows:
            ident = row[key]
            require(type(ident) in (str,int) and str(ident).strip() and str(ident) not in seen, 'id')
            seen.add(str(ident))
        if summing:
            require(all(row[unit_field] == unit for row in rows), 'unit')
            amounts = [_minor(row[field],scale) for row in rows]
            subtotals.append(sum(amounts))
            if report:
                for row, amount in zip(rows, amounts):
                    label = row[group]
                    require(type(label) is str and label and label.strip() == label and len(label) <= 64)
                    bucket = groups.setdefault(label,[0,0,0])
                    require(len(groups) <= 16, 'groups')
                    bucket[0] += 1
                    bucket[1] += _minor(row[plan],scale)
                    bucket[2] += amount
        return rows

    class Pages:
        trace = broker.trace
        remaining = broker.remaining

        def __call__(self, step, args):
            require(step == 'sizes' and args == {} and not self.trace)
            sizes = []
            while total is None or len(seen) < total:
                params = dict(fixed, offset=len(seen), limit=size)
                sizes.append(len(broker(name, params, projection=project_page)))
            return subtotals if summing else sizes

    out = execute('total(call("sizes",{}))', Pages(), command())
    require(type(out['value']) is int and total == len(seen))
    if summing:
        value = out['value']
        require(value == sum(subtotals) and len(subtotals) == len(broker.trace))
        if report:
            require(sum(g[0] for g in groups.values()) == total and sum(g[2] for g in groups.values()) == value)
            planned = sum(g[1] for g in groups.values())
            out['value'] = dict(unit=unit, total=_summary(total,planned,value,scale),
                                groups=[dict(group=k, **_summary(*groups[k],scale)) for k in sorted(groups)])
            encode(out['value'],4096)
        else:
            out['value'] = dict(count=total, sum=_format(value,scale) if total else None, unit=unit)
    else:
        require(out['value'] == total)
    return out


def command():
    path = str(Path(__file__).with_name('worker.py').resolve())
    cmd = ['/usr/bin/prlimit', '--as=201326592', '--cpu=3', '--nofile=64',
           '--fsize=0', '--core=0', '--', '/usr/bin/bwrap', '--unshare-all',
           '--die-with-parent', '--new-session', '--clearenv', '--cap-drop', 'ALL',
           '--ro-bind', '/usr', '/usr']
    for link in ('/lib', '/lib64'):
        if Path(link).exists():
            cmd.extend(['--ro-bind', link, link])
    return cmd + ['--ro-bind', path, '/worker.py', '--chdir', '/',
                  '/usr/bin/python3', '-I', '-B', '-S', '/worker.py']


def exchange(proc, payload, br):
    # Pipe I/O and dispatch share the same run deadline.
    with selectors.DefaultSelector() as sel:
        for stream in (proc.stdin, proc.stdout):
            os.set_blocking(stream.fileno(), False)
        sel.register(proc.stdin, selectors.EVENT_WRITE)
        pending = memoryview(payload + b'\n')
        while pending:
            require(sel.select(br.remaining()), 'write_timeout')
            sent = os.write(proc.stdin.fileno(), pending)
            pending = pending[sent:]
        sel.unregister(proc.stdin)
        sel.register(proc.stdout, selectors.EVENT_READ)
        data = bytearray()
        while not data.endswith(b'\n'):
            require(sel.select(br.remaining()), 'read_timeout')
            chunk = os.read(proc.stdout.fileno(), 8192)
            require(chunk and len(data) + len(chunk) <= 65536, 'protocol')
            data.extend(chunk)
        return json.loads(data)


def execute(src, br, cmd):
    require(type(src) is str and len(src.encode()) <= 8192 and not br.trace)
    payload = encode(src)
    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={}, cwd='/', close_fds=True) as proc:
        try:
            while True:
                msg = exchange(proc, payload, br)
                require(type(msg) is list and msg)
                if msg[0] == 'done':
                    require(len(msg) == 2 and br.trace and all(e['status'] == 'ok' for e in br.trace))
                    encode(msg[1], 4096)
                    require(proc.wait(timeout=br.remaining()) == 0)
                    br.remaining()
                    return {'value': msg[1], 'sources': br.trace, 'untrusted_data': True}
                require(len(msg) == 3 and msg[0] == 'call' and type(msg[1]) is str)
                payload = encode(br(msg[1], msg[2]))
        finally:
            if proc.poll() is None:
                proc.kill()
