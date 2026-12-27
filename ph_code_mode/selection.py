"""Host-side linked sprint selection. Returns ordinary calls, never dispatches writes."""
import re

from . import core, linked


def plan(read_linked, *, linked_scope, status, title):
    """Use the host's linked reader and an explicit, policy-matching sprint.

    Return one complete calls list (empty means no match). Submit immediately
    through the ordinary scheduler in that same turn. Two linked snapshots
    detect projected drift, not changes after planning or unprojected fields.
    No plan constitutes a grant or substitutes for the scheduler's preflight.
    """
    from . import policy
    core.require(type(title) is str and title.strip() and type(status) is str
                 and re.fullmatch('[a-z_]{1,40}', status), 'selection')
    core.require(type(linked_scope) is dict, 'scope')
    expected = linked_scope.copy()


    def check_scope():
        config = policy()
        core.require(config.get('ordinary_changes') is True and config.get('linked') == expected
                     and all(type(expected[k]) is type(v) for k, v in config['linked'].items()), 'scope')

    def read():
        check_scope()
        raw = read_linked()
        result = core.strict_json(raw)
        core.require(type(result) is dict and set(result) == {'value', 'sources', 'untrusted_data'}
                     and result['untrusted_data'] is True, 'incomplete')
        check_scope()
        rows = result['value']
        core.require(type(rows) is dict and set(rows) == {'ids', 'tasks', 'statuses', 'basis'}
                     and all(type(column) is list for column in rows.values()), 'columns')
        ids = rows['ids']
        n = len(ids)
        core.require(all(len(column) == n for column in rows.values()), 'columns')
        # Reconcile the worker projection against the broker's page and GET counts.
        size = expected['limit']
        pages = [min(size, n - start) for start in range(0, n, size)] or [0]
        trace = result['sources']
        core.require(type(trace) is list and len(trace) == 1 + len(pages) + n <= 8
                     and all(type(e) is dict and e.get('status') == 'ok' and type(e.get('rows')) is int
                             for e in trace) and trace[0].get('tool') == linked.TASK
                     and [(e.get('tool'), e['rows']) for e in trace[1:]] ==
                     [(linked.GF, count) for count in pages] + [(linked.UP, 1)] * n, 'incomplete')
        core.require(all(type(i) is int and i > 0 for i in ids) and len(ids) == len(set(ids)), 'target')
        core.require(rows['basis'] == ['direct'] * n, 'basis')
        core.require(all(type(v) is str and re.fullmatch('[a-z_]{1,40}', v)
                         for v in rows['statuses']), 'status')
        core.require(all(type(v) is str and v.strip() for v in rows['tasks']), 'task')
        return rows

    rows = read()
    core.require(rows == read(), 'changed')
    return [dict(name=linked.UP, arguments=dict(action='update', task_id=i, data=dict(title=title)))
            for i, current in zip(rows['ids'], rows['statuses'], strict=True) if current == status]
