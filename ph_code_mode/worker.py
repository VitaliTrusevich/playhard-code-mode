"""Standalone interpreter. No dynamic Python execution, imports from user code or attributes."""
import ast
import json
import sys

ARITY = {'call': 2, 'total': 1, 'column': 2, 'where': 3, 'join': 3, 'count': 1, 'lookup': 5}


def check(ok):
    if not ok:
        raise ValueError('program')


def parse(src):
    check(type(src) is str and 0 < len(src.encode()) <= 8192)
    try:
        tree = ast.parse(src)
    except (SyntaxError, RecursionError) as err:
        raise ValueError('syntax') from err
    check(len(list(ast.walk(tree))) <= 256 and 1 <= len(tree.body) <= 24)
    check(isinstance(tree.body[-1], ast.Expr))
    names = set()

    def validate(node):
        match node:
            case ast.Constant(value=v):
                check(type(v) in (str, int, bool, type(None)))
            case ast.Name(id=k):
                check(k in names)
            case ast.Subscript(value=obj, slice=index):
                validate(obj)
                validate(index)
            case ast.List(elts=values):
                for item in values:
                    validate(item)
            case ast.Dict(keys=keys, values=values):
                check(all(isinstance(k, ast.Constant) and type(k.value) is str for k in keys))
                check(len({k.value for k in keys}) == len(keys))
                for item in values:
                    validate(item)
            case ast.Call(func=ast.Name(id=op), args=args, keywords=[]):
                check(ARITY.get(op) == len(args))
                if op == 'call':
                    check(isinstance(args[0], ast.Constant) and type(args[0].value) is str)
                    check(isinstance(args[1], ast.Dict))
                for arg in args:
                    validate(arg)
            case _:
                raise ValueError('syntax')

    for stmt in tree.body:
        check(isinstance(stmt, (ast.Assign, ast.Expr)))
        validate(stmt.value)
        if isinstance(stmt, ast.Assign):
            check(len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name))
            name = stmt.targets[0].id
            check(name not in names and name not in ARITY)
            names.add(name)
    return tree.body


def join(left, right, key):
    check(type(key) is str and key)

    def index(rows):
        check(type(rows) is list and len(rows) <= 500)
        check(all(type(r) is dict and type(r.get(key)) in (str, int) and r[key] != '' for r in rows))
        indexed = {r[key]: r for r in rows}
        check(len(indexed) == len(rows))
        return indexed
    a, b = index(left), index(right)
    check(a.keys() == b.keys())
    return [{'left': a[k], 'right': b[k]} for k in a]


def run(src, read):
    env = {}

    def apply(op, rows, *args):
        if op == 'call':
            return read(rows, *args)
        check(type(rows) is list)
        if op == 'count':
            return len(rows)
        if op == 'total':
            check(all(type(v) is int for v in rows))
            return sum(rows)
        if op == 'lookup':
            right, fk, pk, field = args
            check(type(right) is list and max(len(rows), len(right)) <= 500)
            check(all(type(k) is str and k for k in (fk, pk, field)))
            for group, key in ((rows, fk), (right, pk)):
                check(all(type(r) is dict and type(r.get(key)) in (int, str) and r[key] != '' for r in group))
            check(all(type(r.get(field)) in (str, int, bool) for r in right))
            index = {r[pk]: r[field] for r in right}
            check(len(index) == len(right))
            return [index.get(r[fk]) for r in rows]
        if op == 'join':
            return join(rows, *args)
        key = args[0]
        check(type(key) is str and all(type(r) is dict for r in rows))
        if op == 'column':
            return [r[key] for r in rows]
        check(op == 'where')
        return [r for r in rows if type(r[key]) is type(args[1]) and r[key] == args[1]]

    def value(x):
        match x:
            case ast.Constant(value=v):
                return v
            case ast.Name(id=k):
                return env[k]
            case ast.Subscript(value=obj, slice=index):
                data, k = value(obj), value(index)
                check((type(data) is dict and type(k) is str) or (type(data) is list and type(k) is int))
                return data[k]
            case ast.List(elts=items):
                return [value(i) for i in items]
            case ast.Dict(keys=keys, values=items):
                return {k.value: value(i) for k, i in zip(keys, items)}
            case ast.Call(func=ast.Name(id=op), args=args):
                return apply(op, *(value(a) for a in args))
            case _:
                raise ValueError('node')

    for stmt in parse(src):
        result = value(stmt.value)
        check(len(json.dumps(result, allow_nan=False)) <= 131072)
        if isinstance(stmt, ast.Assign):
            env[stmt.targets[0].id] = result
    return result


def serve(src, dst):
    def send(msg):
        print(json.dumps(msg, allow_nan=False, separators=(',', ':')), file=dst, flush=True)

    def read(name, args):
        send(['call', name, args])
        return json.loads(src.readline(65538))

    try:
        send(['done', run(json.loads(src.readline(65538)), read)])
    except Exception:
        send(['failed'])


if __name__ == '__main__':
    serve(sys.stdin, sys.stdout)
