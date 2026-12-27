"""Verify Code Mode against real synthetic stdio servers in an isolated Hermes profile."""

import argparse
import json
import logging
from pathlib import Path
import sys
from uuid import uuid4

SOURCES = ('mcp__shelf__list_items', 'mcp__shipments__list_items')
COMBINED = '[' + ','.join(f'count(call({json.dumps(name)},{{}}))' for name in SOURCES) + ']'


def serve(source):
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    app = MCPServer(source)

    @app.tool(annotations=ToolAnnotations(read_only_hint=True))
    def list_items() -> dict:
        return {'data': [{'id': i} for i in (range(1, 4) if source == 'shelf' else range(11, 13))]}

    @app.tool(annotations=ToolAnnotations(read_only_hint=False))
    def not_read_only() -> dict:
        raise RuntimeError('Read-only proof must never call this method')

    app.run(transport='stdio')


def verify(automatic=False):
    from hermes_cli.config import load_config
    from hermes_cli.plugins import discover_plugins
    from tools import calls, deferral, schemas
    from tools.mcp import manager
    from tools.mcp.policy import _store

    logging.basicConfig(level=logging.INFO)
    discover_plugins()
    plugin = calls.registry.get_entry('ph_code_mode')
    assert plugin is not None
    module = sys.modules[plugin.handler.__module__]
    assert Path(module.__file__).resolve().parent.name == 'ph_code_mode'
    config = load_config()['mcp_servers']
    assert set(config) == {'shelf', 'shipments'}
    manager.register_mcp_servers(config)
    targets = SOURCES
    excluded = 'mcp__shelf__not_read_only'
    assert all(name in _store.tool_server_names for name in [*targets, excluded])
    assert all(module.bridge.admitted(name) for name in targets)
    assert not module.bridge.admitted(excluded)
    sets = tuple(sorted({'ph_code_mode', *(calls.registry.get_toolset_for_tool(n) for n in targets)}))

    def run(tool, args, disabled=()):
        scope = {'enabled_toolsets': sets, 'disabled_toolsets': tuple(disabled)}
        bound = dict(scope, task_id='compat', session_id='compat', turn_id='probe',
                     tool_call_id=uuid4().hex, api_request_id=None, conversation_id=None,
                     enabled_tools=('ph_code_mode', 'tool_call'))

        def catalog():
            definitions = schemas.get_tool_definitions(
                **scope, quiet_mode=True, skip_tool_search_assembly=True)
            return bound, deferral.scoped_deferrable_names(definitions)

        with calls.phcm_bind_read_catalog(catalog):
            return json.loads(calls.handle_function_call(tool, args, **bound))

    discovery = run('ph_code_mode', {'op': 'search'})
    assert set(discovery.get('matches', {})) == set(targets), discovery
    if automatic:
        assert module.policy().get('automatic_mcp_reads') is True
        assert set(module.SCHEMA['parameters']['properties']['op']['enum']) == {
            'search', 'run', 'page_count', 'auto'}
        assert 'error' in run('ph_code_mode', {'op': 'apply'})
        native_name = 'synthetic_native_tool'
        native_schema = {'type': 'object', 'additionalProperties': False}
        native_rule = {'args': native_schema, 'read_only': True, 'fields': ['id'], 'path': ['data']}
        assert not module.core.catalog([{'name': native_name, 'parameters': native_schema}],
                                       {native_name}, {native_name: native_rule})
        assert excluded not in discovery['matches']
        from plugins.ph_code_mode.discovery import project, require_independent_calls
        for rejected, arg in (
            (project, {'result': {'items': [{'id': 1}], 'meta': {'has_more': True, 'total': 3}}}),
            (require_independent_calls, f'a=call("{targets[0]}",{{}})\ncall("{targets[1]}",{{"id":a[0]["id"]}})'),
        ):
            try:
                rejected(arg)
            except ValueError:
                pass
            else:
                raise AssertionError('An incomplete or cross-service source was accepted')
    results = {}
    for name, count in zip(targets, (3, 2)):
        assert discovery['matches'][name]['auto'] == ['count']
        baseline = run('tool_call', {'calls': [{'name': name, 'arguments': {}}]})
        ids = {item['id'] for item in json.loads(baseline['result'])['data']}
        found = run('ph_code_mode', {'op': 'run', 'source': f'call({json.dumps(name)},{{}})'})
        total = run('ph_code_mode', {'op': 'auto', 'query': name, 'metric': 'count'})
        assert {item['id'] for item in found['value']} == ids and len(ids) == count
        assert total['value'] == count
        results[name] = dict(rows=count, exact_id_match=True)

    disabled = [calls.registry.get_toolset_for_tool(targets[0])]
    scoped = run('ph_code_mode', {'op': 'search'}, disabled)
    assert set(scoped['matches']) == {targets[1]}, scoped
    assert 'error' in run('ph_code_mode', {'op': 'auto', 'query': targets[0], 'metric': 'count'}, disabled)
    combined = run('ph_code_mode', {'op': 'run', 'source': COMBINED})
    assert combined.get('value') == [3, 2], combined
    assert 'error' in run('ph_code_mode', {'op': 'run', 'source': COMBINED}, disabled)
    assert 'error' in run('ph_code_mode', {'op': 'run', 'source': f'call({json.dumps(excluded)},{{}})'})
    print(json.dumps(dict(transport='stdio', no_connector_code_changes=True, code_mode=results,
                          combined_counts=combined['value'], read_only_hint_enforced=True,
                          session_toolset_enforced=True)))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--serve', choices=('shelf', 'shipments'))
    parser.add_argument('--automatic', action='store_true')
    args = parser.parse_args()
    if args.serve:
        serve(args.serve)
    else:
        verify(args.automatic)
