"""Scope is injected by the trusted host only, never by model arguments."""
import uuid
from . import core


def trusted_read(name, server, hints):
    from tools.mcp import policy, schema
    if not server:
        return False
    matches = [raw for raw in hints if schema.mcp_prefixed_tool_name(server, raw) == name]
    return (len(matches) == 1 and hints[matches[0]] is True
            and policy._tool_is_read_only(server, matches[0]) is True)


def admitted(name):
    if name == 'upservice_tasks':
        return True  # Explicit action check in core.authorize.
    from tools.mcp import policy
    store = policy._store
    server = store.tool_server_names.get(name)
    if not server:
        return False
    key = policy._resolve_server_key(server)
    with store.lock:
        if store.tool_server_names.get(name) != server:
            return False
        hints = dict(store.tool_read_only_hints.get(key, {}))
    return trusted_read(name, server, hints)


def route(ctx, definitions, scoped, dispatch, rules):
    core.require(all(ctx.get(k) for k in ('session_id', 'task_id', 'turn_id', 'enabled_toolsets')), 'scope')
    scope = {}
    for key in ('enabled_toolsets', 'disabled_toolsets'):
        core.require(isinstance(ctx.get(key), (tuple, list)), 'scope')
        core.require(all(type(s) is str and s for s in ctx[key]), 'scope')
        scope[key] = list(ctx[key])
    ids = {k: ctx.get(k) for k in ('task_id', 'session_id', 'turn_id', 'conversation_id', 'api_request_id')}

    def current():
        defs = definitions(**scope, quiet_mode=True, skip_tool_search_assembly=True) or []
        return core.catalog(defs, scoped(defs), rules)

    def send(name, args):
        core.authorize(name, args, current(), rules)
        request = {'calls': [{'name': name, 'arguments': args}]}
        call_id = 'phcm_' + uuid.uuid4().hex
        core.check_dispatch_deadline()
        return dispatch('tool_call', request, **ids, **scope, tool_call_id=call_id)

    return current, send
