"""Exact monotone reachability, shortest regression search and structural keys."""
from collections import deque
import hashlib
import json
if __package__:
    from .core import blocked, verify
else:
    from core import blocked, verify


def reachable(sc):
    facts = set(sc['start'])
    while True:
        before = len(facts)
        for a in sc['actions']:
            if not blocked(sc, a) and set(a['requires']) <= facts:
                facts.update(a['gives'])
        if sc['goal'] in facts:
            return True
        if len(facts) == before:
            return False


def shortest_path(sc):
    """Breadth-first backward planning over required fact sets (unit action cost)."""
    if not reachable(sc):
        return None
    start = set(sc['start'])
    initial = frozenset({sc['goal']} - start)
    queue = deque([(initial, [])])
    seen = {initial}
    while queue:
        needed, reverse_path = queue.popleft()
        if not needed:
            path = reverse_path[::-1]
            if verify(sc, path)[0]:
                return path
            continue
        for action in sc['actions']:
            if blocked(sc, action) or not needed.intersection(action['gives']):
                continue
            before = frozenset((set(needed) - set(action['gives']) | set(action['requires'])) - start)
            if before not in seen:
                seen.add(before)
                queue.append((before, reverse_path + [action['id']]))
    raise ValueError('Reachable graph did not produce a verifiable shortest plan')


def structure_key(sc):
    """Name/order-invariant colored incidence-graph WL fingerprint.

    Isomorphic graphs always share a key. Nonisomorphic WL collisions are also
    rejected, conservatively discarding extra graphs rather than permitting leaks.
    Directed edges distinguish requires/gives/control. Names, start/goal labels,
    active-control flags and metadata are ignored: even differently patched
    copies of the same topology cannot cross split boundaries.
    """
    nodes, edges = {}, []
    facts = {f for a in sc['actions'] for f in a['requires'] + a['gives']} | set(sc['start']) | {sc['goal']}
    for f in facts:
        nodes['f:' + f] = ('fact',)
    for c in {a['control'] for a in sc['actions'] if a.get('control')}:
        nodes['c:' + c] = ('control',)  # a control no action uses does not make a new puzzle
    for a in sc['actions']:
        key = 'a:' + a['id']
        nodes[key] = ('action',)
        edges.extend(('f:' + f, key, 'requires') for f in set(a['requires']))
        edges.extend((key, 'f:' + f, 'gives') for f in set(a['gives']))
        if a.get('control'):
            edges.append(('c:' + a['control'], key, 'controls'))
    def hash_value(value):
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
    colors = {key: hash_value(value) for key, value in nodes.items()}
    neighbors = {key: [] for key in nodes}
    for source, target, kind in edges:
        neighbors[source].append(('out', kind, target))
        neighbors[target].append(('in', kind, source))
    for _ in range(12):
        colors = {key: hash_value((colors[key], sorted((direction, kind, colors[other])
                  for direction, kind, other in neighbors[key]))) for key in nodes}
    return hash_value(sorted(colors.values()))
