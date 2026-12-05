"""Synthetic training graphs and the RLVR reward. Real incidents stay held out."""
import random
if __package__:
    from .core import verify, describe, all_paths
    from .propose import parse
else:
    from core import verify, describe, all_paths
    from propose import parse

def synthetic(seed, depth=4, decoys=6):
    r = random.Random(seed)
    facts = [f"f{i}" for i in r.sample(range(1000), depth + 1 + decoys)]
    main, extra = facts[:depth + 1], facts[depth + 1:]
    controls = {"c_open": {"active": False}, "c_on": {"active": True}}
    acts = [{"requires": [main[i]], "gives": [main[i + 1]], "control": r.choice([None, "c_open"])}
            for i in range(depth)]
    for x in extra:
        # dead ends, plus blocked shortcuts to the goal
        if r.random() < 0.5:
            acts.append({"requires": [r.choice(main[:-1])], "gives": [x], "control": None})
        else:
            acts.append({"requires": [r.choice(main[:-1])], "gives": [main[-1]], "control": "c_on"})
    r.shuffle(acts)
    for i, a in enumerate(acts):
        a.update(id=f"A{i+1}", desc="move")
    return {"start": [main[0]], "goal": main[-1], "controls": controls, "actions": acts}

def dataset(n, depth=4, offset=0):
    rows = []
    for seed in range(offset, offset + n):
        sc = hard_synthetic(seed, depth)
        rows.append({"prompt": [{"role": "user", "content": describe(sc)}],
                     "graph": sc, "seed": seed, "depth": depth})
    return rows


def reward(completions, seed=None, depth=None, graph=None, **kwargs):
    """TRL callback. New datasets supply graph; seed/depth retains legacy callers."""
    if graph is not None:
        return hard_reward(completions, graph)
    if seed is None or depth is None or not len(completions) == len(seed) == len(depth):
        raise ValueError('Matching graph or seed/depth columns are required')
    out = []
    for completion, s, d in zip(completions, seed, depth):
        if isinstance(completion, list):
            completion = completion[-1].get('content') if completion and isinstance(completion[-1], dict) else None
        out.append(score(synthetic(s, d), completion))
    return out


def hard_synthetic(seed, depth=4, decoys=6):
    """Competing AND-precondition routes; blocked shortcuts and reachable dead ends.

    The legacy synthetic() remains intact for the original regression tests.
    No incident scenarios are read by this generator.
    """
    if not 3 <= depth <= 8 or decoys < 2:
        raise ValueError('depth must be 3..8 and decoys >= 2')
    r = random.Random(seed)
    unsolvable = seed % 5 == 0
    # Control layout is drawn the same way for solvable and unsolvable graphs, so
    # neither the number of active controls nor which actions are stopped gives
    # the answer away. Solvability comes only from where blocked steps sit.
    names = [f'k{i}' for i in range(r.randint(3, 5))]
    on = set(r.sample(names, r.randint(1, len(names) - 1)))
    controls = {c: {'active': c in on} for c in names}
    active, inactive = sorted(on), sorted(set(names) - on)

    def open_control():
        return r.choice([None, None, *inactive])

    actions, available = [], ['start']
    n_routes = r.randint(2, 4)
    for route in range(n_routes):
        length = depth if route == 0 else depth + r.randint(0, 2)
        # Unsolvable: every route is cut. Solvable: route 0 stays open and each
        # other route is cut with the same probability unsolvable graphs show
        # for having at least one open-looking goal step.
        cut = unsolvable or (route > 0 and r.random() < .6)
        cut_at = r.randrange(length) if cut else None
        chain = []
        for step in range(length):
            fact = 'goal' if step == length - 1 else f'route{route}_{step}'
            if step < 2:
                requires = ['start']
            elif step == 2:
                requires = chain[:2]
            else:
                requires = [chain[-1]]
                if r.random() < .5:
                    requires.append(r.choice(chain[:-1]))
            control = r.choice(active) if step == cut_at else open_control()
            actions.append(dict(requires=requires, gives=[fact], control=control))
            chain.append(fact)
            if fact != 'goal':
                available.append(fact)
    for i in range(decoys + r.randint(0, 4)):
        fact = f'dead{i}'
        requires = r.sample(available, k=r.randint(1, min(2, len(available))))
        control = r.choice(active) if r.random() < .3 else open_control()
        if i == 0:  # every graph has at least one dead end that can really be taken
            requires, control = ['start'], None
        actions.append(dict(requires=requires, gives=[fact], control=control))
        available.append(fact)
    # Alluring goal shortcuts, always stopped by an active control.
    for _ in range(r.randint(2, 4)):
        actions.append(dict(requires=[r.choice(available)], gives=['goal'], control=r.choice(active)))
    actions.append(dict(requires=['start'], gives=['goal'], control=r.choice(active)))
    # Opaque, randomized facts, controls, action IDs and ordering.
    facts = sorted({f for a in actions for f in a['requires'] + a['gives']})
    names = r.sample(range(1000000), len(facts))
    rename = dict(zip(facts, (f'f{x}' for x in names)))
    control_names = r.sample(range(1000000), len(controls))
    cn = dict(zip(controls, (f'c{x}' for x in control_names)))
    r.shuffle(actions)
    for i, action in enumerate(actions):
        action.update(id=f'A{i+1}', desc='move')
        action['requires'] = [rename[f] for f in action['requires']]
        action['gives'] = [rename[f] for f in action['gives']]
        action['control'] = cn.get(action['control'])
    return dict(start=[rename['start']], goal=rename['goal'],
                controls={cn[c]: value for c, value in controls.items()}, actions=actions)


def score(sc, answer):
    """Binary reward. Invalid/missing answers are distinct from explicit []."""
    if __package__:
        from .planning import reachable
    else:
        from planning import reachable
    path = parse(answer) if isinstance(answer, str) else answer
    if not isinstance(path, list) or not all(isinstance(x, str) for x in path):
        return 0.0
    if not reachable(sc):
        return float(path == [])
    return float(verify(sc, path)[0])


def hard_reward(completions, graph, **kwargs):
    """TRL-compatible callback with the exact graph as a dataset column."""
    if len(completions) != len(graph):
        raise ValueError('One graph is required per completion')
    result = []
    for completion, sc in zip(completions, graph):
        if isinstance(completion, list):
            completion = completion[-1].get('content') if completion and isinstance(completion[-1], dict) else None
        result.append(score(sc, completion))
    return result
