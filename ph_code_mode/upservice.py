"""Optional Upservice task lookup and title update for the managed profile."""
import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from . import core

TASKS = 'https://public.upservice.io/v1/tasks'
NAME = 'upservice_tasks'
READ_ACTIONS = frozenset(('get', 'list', 'projects', 'employees'))


def valid_rename(args):
    if (type(args) is not dict or set(args) != {'action', 'task_id', 'data'}
            or args['action'] != 'update' or type(args['task_id']) is not int
            or not 0 < args['task_id'] < 2**63 or type(args['data']) is not dict
            or set(args['data']) != {'title'}):
        return False
    title = args['data']['title']
    return type(title) is str and 2 <= len(title) <= 512 and title.isprintable()


_RENAME_RU = re.compile(
    r'Переименуй(?:, пожалуйста,)? (?:тестовую )?задачу №(?P<number>[1-9][0-9]{0,18})'
    r'(?: в Upservice)? в «(?P<title>[^«»\r\n]{2,512})»[.!]?'
    r'(?: (?:Потом |Затем )?перечитай карточку'
    r'(?: и скажи, какое название у неё сейчас)?[.!]?)?', re.IGNORECASE
)
_RENAME_EN = re.compile(
    r'(?:Please )?rename (?:Upservice )?(?:test )?task #(?P<number>[1-9][0-9]{0,18})'
    r' to "(?P<title>[^"\r\n]{2,512})"[.!]?(?: Then read it back[.!]?)?', re.IGNORECASE
)


def matches_user_rename(args):
    from gateway.session_context import _SESSION_TURN_EVENT

    if not valid_rename(args):
        return False
    event = _SESSION_TURN_EVENT.get()
    source = getattr(event, 'source', None)
    text = getattr(event, 'text', None)
    if getattr(source, 'chat_type', None) not in ('dm', 'private') or type(text) is not str:
        return False
    match = _RENAME_RU.fullmatch(text.strip()) or _RENAME_EN.fullmatch(text.strip())
    return bool(match and int(match['number']) == args['task_id'] and match['title'] == args['data']['title'])


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _request(method, task, key, data=None):
    body = core.encode(data, 4096) if data is not None else None
    request = Request(f'{TASKS}/{task}', method=method, data=body, headers={
        'Authorization': key, 'Content-Type': 'application/json', 'Accept': 'application/json',
    })
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if method == 'PATCH':
            core.require(200 <= response.status < 300, 'update_status')
            return None
        raw = response.read(262145)
    core.require(len(raw) <= 262144, 'response_too_large')
    item = core.strict_json(raw.decode('utf-8'))
    core.require(type(item) is dict and type(item.get('id')) is int and item['id'] == task, 'task_number')
    return {field: item[field] for field in ('id', 'title', 'status') if field in item}


def register(ctx):
    from hermes_cli.config import get_env_value
    from hermes_cli.plugins import get_plugin_manager
    from tools.registry import registry

    core.require(registry.get_entry(NAME) is None, 'An Upservice connector with this tool name is already registered')
    schema = {
        'name': NAME,
        'description': 'Read one Upservice task by number. On an explicit request, rename that task '
                       'using action=update, the exact task_id, and data containing only title. '
                       'Return the verified title only after readback. Never blindly retry a write.',
        'parameters': {
            'type': 'object', 'additionalProperties': False, 'required': ['action', 'task_id'],
            'properties': {
                'action': {'type': 'string', 'enum': ['get', 'update']},
                'task_id': {'type': 'integer', 'minimum': 1, 'maximum': 2**63 - 1},
                'data': {'type': 'object', 'properties': {'title': {'type': 'string'}},
                         'required': ['title'], 'additionalProperties': False},
            },
        },
    }

    def handle(args, **kwargs):
        try:
            task = args.get('task_id')
            core.require(type(task) is int and 0 < task < 2**63, 'task_number')
            action = args.get('action')
            if action == 'update':
                route = getattr(get_plugin_manager(), '_phcm_ordinary', None)
                if route is None or not route.allows_upservice_title(args):
                    return '{"success":false,"denied":true}'
            else:
                core.require(action == 'get' and set(args) == {'action', 'task_id'}, 'action')
            key = get_env_value('UPSERVICE_API_KEY')
            core.require(type(key) is str and bool(key.strip()), 'missing_credential')
            if action == 'get':
                return core.encode({'success': True, 'result': _request('GET', task, key)}).decode()
            _request('PATCH', task, key, args['data'])
            current = _request('GET', task, key)
            core.require(current.get('title') == args['data']['title'], 'title_readback')
            return core.encode({'success': True, 'result': {'verified': True, 'data': current}}).decode()
        except HTTPError as error:
            error.close()
            return json.dumps({'success': False, 'http_status': error.code, 'error': 'upservice_http_error'})
        except (URLError, ValueError, TypeError, KeyError, OSError):
            return '{"success":false,"error":"upservice_incomplete"}'

    return ctx.register_tool(name=NAME, toolset='upservice', schema=schema, handler=handle)
