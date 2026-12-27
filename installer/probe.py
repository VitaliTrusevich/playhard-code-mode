"""Service-account probe. No MCP business method calls and no credentials in reports."""
import json
import os
from pathlib import Path
import sys


def start(runtime):
    if not os.getuid():
        raise RuntimeError('requires a service account')
    os.environ['HERMES_INSTALL_STATE_DIR'] = str(runtime / 'sealed-install-state')
    sys.path.insert(0, str(runtime / 'host'))
    import hermes_bootstrap
    from dotenv import load_dotenv
    load_dotenv(Path(os.environ['HERMES_HOME']) / '.env', override=False)


def probe():
    from hermes_cli.config import load_config
    from hermes_cli.plugins import discover_plugins, get_plugin_manager
    from tools import calls
    from tools.mcp import manager
    from tools.mcp.policy import _store
    discover_plugins()
    config = load_config()
    plugins = get_plugin_manager().list_plugins()
    active = {key for p in plugins if p['enabled'] and not p['error'] for key in (p['key'], p['name'])}
    cfg = config.get('plugins') or {}
    requested = set(cfg.get('enabled') or []) - set(cfg.get('disabled') or [])
    if not requested <= active:
        raise RuntimeError('configured plugin unavailable')
    entry = calls.registry.get_entry('ph_code_mode')
    if not entry:
        raise RuntimeError('Code Mode plugin missing')
    module = sys.modules[entry.handler.__module__]
    if module.policy().get('automatic_mcp_reads') is not True:
        raise RuntimeError('automatic reads not enabled')
    servers = {**get_plugin_manager().get_portable_mcp_servers(), **(config.get('mcp_servers') or {})}
    expected = {name for name, spec in servers.items() if manager.mcp_server_enabled(spec)}
    manager.discover_mcp_tools()
    enabled, failed = manager.mcp_reload_outcome()
    if (failed or expected - set(enabled) or set(enabled) - set(manager.get_registered_mcp_server_names())
            or any(getattr(manager._get_connected_server_for_call(name), 'session', None) is None
                   for name in enabled)):
        raise RuntimeError('enabled MCP missing')
    names = list(_store.tool_server_names)
    eligible = sum(module.bridge.admitted(n) for n in names)
    if enabled and not eligible:
        raise RuntimeError('no trusted MCP read method')
    return dict(plugins=len(requested), mcp=len(enabled), eligible=eligible)


def notify(chat, message):
    import asyncio
    from gateway.config import load_gateway_config, Platform
    from plugins.platforms.telegram.telegram_network import bot_api_urls
    from telegram import Bot
    cfg = load_gateway_config(strict=True).platforms[Platform.TELEGRAM]
    if chat not in {s.strip() for s in os.environ.get('TELEGRAM_ALLOWED_USERS', '').split(',')}:
        raise RuntimeError('chat not in explicit allowlist')
    async def post():
        async with Bot(token=cfg.token, **(bot_api_urls(cfg.extra) or {})) as bot:
            result = await bot.send_message(chat_id=int(chat), text=message)
            if result.chat.id != int(chat):
                raise RuntimeError('unexpected recipient')
    asyncio.run(post())
    return {'sent': True}


if __name__ == '__main__':
    start(Path(sys.argv[1]))
    proof = probe() if len(sys.argv) == 2 else notify(*sys.argv[2:])
    print('PHCM_RESULT=' + json.dumps(proof))
