"""One fixed, read-only exchange: GoalFlow sprint links -> Upservice task cards."""
import json
import re
import uuid
from . import core, bridge
from .core import require

GF = 'mcp__goalflow__list_roadmap_upservice_links'
TASK = 'mcp__goalflow__list_roadmap_initiatives'
UP = 'upservice_tasks'
PROGRAM = """links=call('links',{})
cards=call('cards',{})
{'basis':column(links,'basis'),'tasks':column(links,'task_number'),'ids':column(links,'upservice_task_id'),'statuses':lookup(links,cards,'upservice_task_id','id','status')}"""


def run(config, scope, host, audit, *, discover=False):
    require(set(config) == {'process_id', 'year', 'roadmap_sprint_id', 'limit', 'mode'})
    for key in ('process_id', 'roadmap_sprint_id'):
        require(str(uuid.UUID(config[key])) == config[key])
    size = config['limit']
    require(type(size) is int and 1 <= size <= 100)
    require(type(config['year']) is int and 2000 <= config['year'] <= 2100)
    require(type(config['mode']) is str and re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', config['mode']))
    fixed = dict(config)
    task_args = dict(process_id=config['process_id'], year=config['year'], sprint_id=config['roadmap_sprint_id'],
                     placement='roadmap', roadmap_item_kind='roadmap_task')
    tasks = {}
    allowed = set()
    pages = []
    seen = set()
    total = None

    def rule(properties, fields):
        return dict(read_only=True, fields=fields, path=['rows'],
                    args=dict(type='object', additionalProperties=False,
                              required=list(properties), properties=properties))

    props = {k:{'const':v} for k,v in fixed.items()}
    props['offset'] = dict(type='integer', minimum=0, maximum=499)
    rules = {GF:rule(props, ['task_number','upservice_task_id']),
             UP:rule({'action':{'const':'get'}, 'task_id':{'type':'integer','minimum':1}}, ['id','status'])}
    rules[TASK] = dict(rule({k:{'const':v} for k,v in task_args.items()}, ['id','task_number']),
                       path=['structuredContent','data'])
    current, send = bridge.route(scope, *host, rules)
    require(set(current()) == {GF,UP,TASK})
    if discover:
        require(set(current()) == {GF,UP,TASK})
        return {'matches': {'linked': {'op': 'linked'}}, 'more': False}

    class Reads(core.Broker):
        def project_response(self, name, args, data):
            nonlocal total
            if name == TASK:
                return super().project_response(name, args, data)
            if name == UP:
                require(data.get('success') is True)
                card = data['result']
                require(type(card['id']) is int and card['id'] == args['task_id'])
                require(type(card['status']) is str and re.fullmatch('[a-z_]{1,40}',card['status']))
                return core.project(dict(data, rows=[card]), rules[UP])
            content = data['structuredContent']
            page = dict(content['data'])
            rows = page['links']
            count = page.pop('total')
            nxt = page.pop('next_offset')
            require(type(count) is int and 0 <= count <= 500 and total in (None,count))
            total = count
            end = args['offset'] + len(rows)
            require(len(rows) == min(size, count-args['offset']))
            require((end == count and nxt is None) or (end < count and type(nxt) is int and nxt == end))
            cleaned = dict(data, structuredContent=dict(content, data=page))
            projected = core.project(cleaned, dict(rules[GF], path=['structuredContent','data','links']))
            for row, item in zip(rows, projected):
                target = fixed['roadmap_sprint_id']
                require(row['initiative_id'] in tasks and tasks[row['initiative_id']] == item['task_number'])
                if row['sprint_id'] is None:
                    require(row.get('status_sync_sprint_id') == target)
                    item['basis'] = 'sync_only'
                else:
                    require(row['sprint_id'] == target)
                    item['basis'] = 'direct'
                require(type(row['id']) is str and row['id'] and row['id'] not in seen)
                seen.add(row['id'])
                require(type(item['task_number']) is str and item['task_number'].strip())
                value = item['upservice_task_id']
                require(type(value) in (str,int) and re.fullmatch('[1-9][0-9]{0,14}',str(value)))
                item['upservice_task_id'] = int(value)
            return projected

    broker = Reads(current, rules, send, audit)
    state = 'links'

    class Pipeline:
        trace = broker.trace
        remaining = broker.remaining

        def __call__(self, step, args):
            nonlocal state
            require(args == {} and step == state)
            if step == 'links':
                for task in broker(TASK,task_args):
                    require(type(task['id']) is str and task['id'] and task['id'] not in tasks)
                    tasks[task['id']] = task['task_number']
                while total is None or len(pages) < total:
                    pages.extend(broker(GF,dict(fixed,offset=len(pages))))
                allowed.update(r['upservice_task_id'] for r in pages)
                require(len(allowed) + len(broker.trace) <= broker.limit, 'budget')
                state = 'cards'
                return pages
            require(step == 'cards')
            state = 'done'
            cards = []
            for task in sorted(allowed):
                cards.extend(broker(UP,dict(action='get',task_id=task)))
            return cards

    result = core.execute(PROGRAM, Pipeline(), core.command())
    require(state == 'done' and len(result['value']['statuses']) == total)
    require(None not in result['value']['statuses'])
    return result
