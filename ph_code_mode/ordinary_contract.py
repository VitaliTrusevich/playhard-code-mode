"""Admin-only ordinary CREATE or UPDATE pair. Never a grant, ticket or model argument.

mutations[write_name] = {kind: create|update, write: endpoint, read: endpoint}.
Each endpoint has args, path, optional json_result, and response_contract
(version, tool, id_arg, id_field, id_type, fields), as in protected reads.
GET fields double as the exact writable set. ACK returns the same fields or
just the target. CREATE omits id_arg on write; its ACK assigns a positive
signed-64 integer accepted by GET. Both endpoints take flat, closed, required arguments.
"""
from dataclasses import dataclass

from . import changes, contracts, core
from .changes import canonical
from .core import require


@dataclass(frozen=True)
class Endpoint:
    response: contracts.ResponseContract
    arg: str | None
    schema: str

    @property
    def name(self):
        return self.response.tool


def _endpoint(endpoint, *, assigning=False):
    require(type(endpoint) is dict and set(endpoint) - {'json_result'} == {'args', 'path', 'response_contract'})
    spec = endpoint['response_contract']
    require(type(endpoint['path']) is list and type(spec) is dict)
    schema = endpoint['args']
    require(type(schema) is dict and schema.get('type') == 'object' and schema.get('additionalProperties') is False)
    # This adapter only models flat scalar inputs. Reject schema applicators
    # at both levels rather than silently ignoring nested format constraints.
    require(schema.keys() <= {'type', 'title', 'description', 'properties', 'required', 'additionalProperties'})
    require(type(schema.get('properties')) is dict)
    for prop in schema['properties'].values():
        require(type(prop) is dict and prop.keys() <= {
            'type', 'title', 'description', 'format', 'enum', 'const', 'pattern',
            'minLength', 'maxLength', 'minimum', 'maximum', 'exclusiveMinimum',
            'exclusiveMaximum', 'multipleOf', 'default', 'examples'})
    if assigning:
        require(set(spec) == {'version', 'tool', 'id_field', 'id_type', 'fields'})
        require(spec['id_type'] == 'int' and type(spec['fields']) is dict)
        response = contracts.ResponseContract(spec['version'], spec['tool'], tuple(endpoint['path']),
            spec['id_field'], 'int', tuple(spec['fields'].items()), endpoint.get('json_result', False))
        return Endpoint(response, None, canonical(schema))
    response, arg = core._lookup(spec['tool'], dict(endpoint, fields=['id']), schema)
    require(response.id_type in ('uuid', 'int'))
    # Use the same reserved-name and alias checks on input identifiers.
    contracts.ResponseContract(1, response.tool, (), arg, response.id_type)
    return Endpoint(response, arg, canonical(schema))


@dataclass(frozen=True)
class Pair:
    write: Endpoint
    read: Endpoint
    server: str

    def record(self, method, lookup, raw):
        require(set(lookup) == {self.read.arg})
        return contracts.decode(self.read.response, method, raw, expected_id=lookup[self.read.arg])

    def pin(self, scope, registered):
        """Recheck BOTH methods even at the last pre-write continuation."""
        from tools import calls, schemas, deferral
        from tools.mcp import policy, schema
        defs = schemas.get_tool_definitions(**scope, quiet_mode=True, skip_tool_search_assembly=True)
        names = deferral.scoped_deferrable_names(defs)
        functions = [d.get('function', d) for d in defs]
        store = policy._store
        key = policy._resolve_server_key(self.server)
        for endpoint in (self.write, self.read):
            name = endpoint.name
            require(name in names)
            item, = [f for f in functions if f.get('name') == name]
            entry = calls.registry.get_entry(name)
            require(entry and not entry.is_async and registered.setdefault(name, entry) is entry)
            require(entry.schema['name'] == name and canonical(entry.schema['parameters']) ==
                    canonical(item['parameters']) == endpoint.schema)
            with store.lock:
                require(store.tool_server_names.get(name) == self.server)
                hints = dict(store.tool_read_only_hints[key])
            raw, = [k for k in hints if schema.mcp_prefixed_tool_name(self.server, k) == name]
            require(raw == name.split('__')[2] and hints[raw] is (endpoint is self.read))
            require(not policy._untrusted(self.server))
            if endpoint is self.read:
                require(policy._tool_is_read_only(self.server, raw) is True)


@dataclass(frozen=True)
class Create(Pair):
    def prepare(self, args):
        require(type(args) is dict and args.keys() == dict(self.read.response.fields).keys())
        require(core.Validator(core.strict_json(self.write.schema)).is_valid(args))
        for field, kind in self.read.response.fields:
            if kind == 'uuid':
                contracts.ResponseContract(1, self.write.name, (), 'id', 'uuid').check_target(args[field])
            else:
                require(type(args[field]) is {'bool': bool, 'str': str, 'int': int}[kind])
                if kind == 'str':
                    args[field].encode('utf-8')  # Reject unpaired surrogates as the decoder does.
        return dict(operation=self.write.name, after=args.copy()), None

    def step(self, change):
        return dict(write=self.write.name, read=self.read.name, arguments=change['after'].copy(),
                    create=True, after=change['after'].copy())

    def acknowledgement(self, method, change, raw):
        # Only the assigned ID comes from the ACK. Re-decode the ORIGINAL
        # text to enforce exact envelopes, types and duplicate-key rejection.
        spec = self.write.response
        obj = core.strict_json(raw)
        for key in spec.path:
            require(type(obj) is dict and key in obj)
            obj = obj[key]
            if key == 'result' and spec.json_result:
                require(type(obj) is str)
                obj = core.strict_json(obj)
        require(type(obj) is dict and spec.id_field in obj)
        record = contracts.decode(spec, method, raw, expected_id=obj[spec.id_field])
        if spec.fields:
            require(canonical(record) == canonical(dict(change['after'], id=record['id'])))
        return record


@dataclass(frozen=True)
class Update(Pair):
    def prepare(self, args):
        require(type(args) is dict)
        target = args[self.write.arg]
        fields = {k: v for k, v in args.items() if k != self.write.arg}
        spec = self.read.response
        require(fields.keys() == dict(spec.fields).keys())
        # Enforce exact field types before any I/O (including bool vs int).
        flat = contracts.ResponseContract(1, spec.tool, (), spec.id_field, spec.id_type, spec.fields)
        contracts.decode(flat, spec.tool, canonical({spec.id_field: target, **fields}), expected_id=target)
        lookup = {self.read.arg: target}
        for endpoint, payload in ((self.write, args), (self.read, lookup)):
            schema = core.strict_json(endpoint.schema)
            require(not any(k in endpoint.schema for k in ('"$ref"', '"$dynamicRef"', '"$recursiveRef"')))
            require(core.Validator(schema).is_valid(payload))
        return dict(operation=self.write.name, target=target, after=fields), lookup

    def step(self, change):
        before, after, target = change['before'], change['after'], change['target']
        require(before.keys() == after.keys() and all(canonical(before[k]) != canonical(v) for k, v in after.items()))
        return dict(write=self.write.name, read=self.read.name, arguments={self.write.arg: target, **after},
                    lookup={self.read.arg: target}, before=dict(before, id=target), after=dict(after, id=target))

    def acknowledgement(self, method, change, raw):
        record = contracts.decode(self.write.response, method, raw, expected_id=change['target'])
        if self.write.response.fields:
            require(canonical(record) == canonical(dict(change['after'], id=change['target'])))
        return record


def parse(name, rule):
    if type(rule) is not dict or 'write' not in rule:
        return None
    require(set(rule) == {'kind', 'write', 'read'} and rule['kind'] in ('update', 'create'))
    creating = rule['kind'] == 'create'
    write, read = _endpoint(rule['write'], assigning=creating), _endpoint(rule['read'])
    require(name == write.name and name != read.name)
    _, server, method = name.split('__')
    _, read_server, read_method = read.name.split('__')
    require(server == read_server and read_method != 'update')
    if creating:
        require(method not in ('update', 'get') and read_method != 'create')
    else:
        require(method != 'create')
    require(write.response.id_type == read.response.id_type)
    fields = dict(read.response.fields)
    require(fields and (not write.response.fields or dict(write.response.fields) == fields))
    if creating:
        # Reject writable aliases of the server ID and lookup parameter.
        for key in (write.response.id_field, read.arg):
            contracts.ResponseContract(1, name, (), key, 'int', read.response.fields)
    else:
        contracts.ResponseContract(1, name, (), write.arg, write.response.id_type, read.response.fields)
    for endpoint, spec in ((write, fields), (read, {})):
        schema = core.strict_json(endpoint.schema)
        props = schema['properties']
        if creating:
            # Match changes.validate's dispatch limits even without a GET payload.
            encoded = core.encode(schema, 65536)
            require(not any(k in encoded for k in (b'"$ref"', b'"$dynamicRef"', b'"$recursiveRef"')))
            core.Validator.check_schema(schema)
            if endpoint is read:
                target = props[read.arg]
                # Only integer interval bounds can constrain this property.
                # No enum, multipleOf, format, or applicator can punch holes.
                lower = {'minimum': 1, 'exclusiveMinimum': 0}
                upper = {'maximum': 2**63 - 1, 'exclusiveMaximum': 2**63}
                require(target.keys() <= {'type', 'title', 'description', *lower, *upper})
                for key in target.keys() & (lower.keys() | upper.keys()):
                    require(type(target[key]) is int)
                    require(target[key] <= lower[key] if key in lower else target[key] >= upper[key])
        expected = set(spec) if endpoint.arg is None else {endpoint.arg, *spec}
        require(set(props) == set(schema['required']) == expected)
        require(len(schema['required']) == len(props))
        for field, kind in spec.items():
            # Validator treats format as annotation; the decoder enforces UUID syntax.
            if 'format' in props[field]:
                require(props[field]['format'] == 'uuid' and kind == 'uuid')
            require(props[field]['type'] == {'bool': 'boolean', 'int': 'integer', 'uuid': 'string', 'str': 'string'}[kind])
    return (Create if creating else Update)(write, read, server)
