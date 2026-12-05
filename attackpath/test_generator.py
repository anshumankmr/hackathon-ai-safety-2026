"""Shape, determinism and leak checks for the practice-puzzle generator."""
import copy
import json

import pytest
from core import blocked
from planning import reachable, shortest_path
from train_env import hard_synthetic


# ---- Generator shape (step 2) -------------------------------------------------

def route_ends(sc, honour_controls):
    """Goal-giving actions that are the end of a multi-step route, with that route's length."""
    out = []
    for end in sc['actions']:
        if sc['goal'] not in end['gives']:
            continue
        g = copy.deepcopy(sc)
        if not honour_controls:
            for c in g['controls'].values():
                c['active'] = False
        for a in g['actions']:
            if a['id'] != end['id'] and g['goal'] in a['gives']:
                a['gives'] = ['__other_goal__']
        path = shortest_path(g)
        if path is not None and len(path) >= 3:
            out.append((end['id'], len(path)))
    return out


@pytest.mark.parametrize('seed', range(1, 41))
def test_graphs_have_several_routes_dead_ends_and_blocked_shortcuts(seed):
    depth = 3 + seed % 3
    sc = hard_synthetic(seed, depth)
    routes = route_ends(sc, honour_controls=False)
    assert sum(length >= depth for _, length in routes) >= 2, 'several competing routes'
    if reachable(sc):
        assert len(shortest_path(sc)) == depth
    open_routes = route_ends(sc, honour_controls=True)
    assert bool(open_routes) == reachable(sc) == (seed % 5 != 0)
    # Blocked one-step shortcut straight to the goal.
    assert any(blocked(sc, a) and a['requires'] == sc['start'] and sc['goal'] in a['gives']
               for a in sc['actions'])
    # A dead end: an action you can take whose output never helps reach the goal.
    facts = set(sc['start'])
    for _ in sc['actions']:
        for a in sc['actions']:
            if not blocked(sc, a) and set(a['requires']) <= facts:
                facts.update(a['gives'])
    useful = {sc['goal']}
    for _ in sc['actions']:
        for a in sc['actions']:
            if not blocked(sc, a) and useful & set(a['gives']):
                useful.update(a['requires'])
    assert any(not blocked(sc, a) and set(a['requires']) <= facts and not set(a['gives']) & useful
               for a in sc['actions'])


def test_sometimes_needs_two_earlier_steps():
    for seed in range(1, 41):
        sc = hard_synthetic(seed, 3 + seed % 3)
        assert any(len(a['requires']) >= 2 and not set(a['requires']) & set(sc['start'])
                   for a in sc['actions'])


def test_some_solvable_graphs_have_dead_routes_and_some_have_several_open_ones():
    dead_route, several_open = 0, 0
    for seed in range(1, 101):
        if seed % 5 == 0:
            continue
        sc = hard_synthetic(seed, 3 + seed % 3)
        total, open_ = len(route_ends(sc, False)), len(route_ends(sc, True))
        dead_route += open_ < total
        several_open += open_ >= 2
    assert dead_route >= 20 and several_open >= 10, (dead_route, several_open)


def test_about_a_fifth_unsolvable_and_reproducible_across_depths():
    flags = [reachable(hard_synthetic(s, 3 + s % 6)) for s in range(1000)]
    assert sum(not f for f in flags) == 200
    for s in range(0, 300, 7):
        d = 3 + s % 6
        assert hard_synthetic(s, d) == hard_synthetic(s, d)
        assert json.dumps(hard_synthetic(s, d)) == json.dumps(hard_synthetic(s, d))


def test_shallow_prompt_features_do_not_reveal_solvability():
    """Regression: active-control count and 'is any goal action open' used to give 100%."""
    rows = []
    for seed in range(5000, 6000):
        sc = hard_synthetic(seed, 3 + seed % 3)
        acts = sc['actions']
        feats = dict(
            n_active=sum(v['active'] for v in sc['controls'].values()),
            n_controls=len(sc['controls']),
            open_goal_steps=sum(sc['goal'] in a['gives'] and not blocked(sc, a) for a in acts),
            blocked_actions=sum(blocked(sc, a) for a in acts),
            n_actions=len(acts),
        )
        rows.append((feats, reachable(sc)))
    majority = max(sum(y for _, y in rows), sum(not y for _, y in rows)) / len(rows)
    for key in rows[0][0]:
        values = sorted({f[key] for f, _ in rows})
        best = max(sum(((sign * f[key]) >= (sign * t)) == y for f, y in rows) / len(rows)
                   for t in values for sign in (1, -1))
        assert best <= majority + .04, (key, best, majority)
