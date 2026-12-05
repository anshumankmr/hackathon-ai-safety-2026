"""Independent exhaustive search and adversarial reward/split regression tests."""
from collections import deque
import copy
import json
import os
from pathlib import Path
import random
import subprocess
import sys

import pytest
from core import blocked, describe, verify, load
from planning import reachable, shortest_path, structure_key
from propose import parse, random_walk
from train_env import hard_synthetic, hard_reward, dataset, reward, score
from build_splits import build


def exhaustive_distance(sc):
    # Exact forward state search. Remove only actions outside the backwards goal
    # cone; they can never contribute in this monotone, no-delete planning domain.
    relevant = {sc['goal']}
    while True:
        old = set(relevant)
        for a in sc['actions']:
            if not blocked(sc, a) and relevant.intersection(a['gives']):
                relevant.update(a['requires'])
        if old == relevant:
            break
    actions = [a for a in sc['actions'] if not blocked(sc, a) and relevant.intersection(a['gives'])]
    initial = frozenset(sc['start'])
    queue, seen = deque([(initial, 0)]), {initial}
    while queue:
        facts, distance = queue.popleft()
        if sc['goal'] in facts:
            return distance
        for action in actions:
            if set(action['requires']) <= facts:
                after = facts | frozenset(action['gives'])
                if after not in seen:
                    seen.add(after)
                    queue.append((after, distance + 1))
    return None


@pytest.mark.parametrize('seed', range(40))
def test_exhaustive_search_agrees_with_flags_and_shortest_path(seed):
    sc = hard_synthetic(seed, depth=3 + seed % 2, decoys=2)
    distance = exhaustive_distance(sc)
    assert (distance is not None) == reachable(sc) == (seed % 5 != 0)
    path = shortest_path(sc)
    assert (len(path) if path is not None else None) == distance
    if path:
        assert verify(sc, path)[0]


def test_seed_determinism_and_real_two_fact_dependencies():
    for seed in range(20):
        sc = hard_synthetic(seed)
        assert sc == hard_synthetic(seed)
        assert any(len(a['requires']) >= 2 and not set(a['requires']) & set(sc['start']) for a in sc['actions'])
        assert any(blocked(sc, a) and sc['goal'] in a['gives'] for a in sc['actions'])
    assert hard_synthetic(1) != hard_synthetic(2)


def test_empty_answer_is_not_parse_failure():
    unsolvable = hard_synthetic(0)
    assert parse('<answer>[]</answer>') == []
    assert parse('<answer> [] </answer>') == []
    assert parse('[]') is None  # a bare list has no answer block
    assert score(unsolvable, '<answer>[]</answer>') == 1
    for text in [None, '', 'garbage', '{}', '[', '[[]]', '[1]', '[null]', '[]', '[] trailing garbage',
                 '<answer></answer>', '<answer>[[]]</answer>', '<answer>[1]</answer>',
                 '<answer>[null]</answer>', '<answer>[] trailing</answer>',
                 '<answer>[]</answer><answer>nope</answer>']:
        assert parse(text) is None
        assert score(unsolvable, text) == 0
    assert hard_reward([[], [{'role':'assistant'}], '<answer>[]</answer>'], [unsolvable] * 3) == [0, 0, 1]
    assert reward([None], graph=[unsolvable]) == [0]
    with pytest.raises(ValueError):
        hard_reward([], [unsolvable])


def test_last_answer_block_ignores_reasoning_think_blocks_and_trailing_text():
    solvable = hard_synthetic(1)
    path = shortest_path(solvable)
    good = json.dumps(path)
    reasoned = (
        'I might use ["A1"] here.\n'
        '<think>also [2] and ["decoy"]</think>\n'
        '<answer>["not-final"]</answer>\n'
        f'<answer>{good}</answer>\n'
        'after ["ignore"]'
    )
    assert parse(reasoned) == path
    assert score(solvable, reasoned) == 1.0
    assert parse(f'{reasoned}<answer>nope</answer>') is None
    assert score(solvable, f'{reasoned}<answer>nope</answer>') == 0.0
    unsolvable = hard_synthetic(0)
    assert score(unsolvable, '<think>["A1"]</think>\n<answer>[]</answer>\ntrailing [1]') == 1.0
    assert score(unsolvable, '<answer>[]</answer><answer>["A1"]</answer>') == 0.0


def test_padded_reversed_unknown_and_garbage_answers_get_zero():
    for seed in range(1, 20):
        if seed % 5 == 0:
            continue
        graph = hard_synthetic(seed)
        path = shortest_path(graph)
        assert score(graph, f'<answer>{json.dumps(path)}</answer>') == 1
        assert score(graph, path) == float(verify(graph, path)[0])
        for answer in [path + path[-1:], path[::-1], ['unknown-id'], 'garbage', None, [], path[:-1], [path]]:
            assert score(graph, answer) == 0
        # A valid but unrelated action before the final step is padding too.
        facts = set(graph['start'])
        acts = {a['id']: a for a in graph['actions']}
        for step in path[:-1]:
            facts.update(acts[step]['gives'])
        decoy = next((a for a in graph['actions'] if a['id'] not in path and not blocked(graph,a)
                      and set(a['requires']) <= facts and not set(a['gives']) <= facts), None)
        if decoy:
            assert score(graph, path[:-1] + [decoy['id']] + path[-1:]) == 0


def test_structure_key_ignores_all_names_order_and_metadata():
    sc = hard_synthetic(17)
    renamed = copy.deepcopy(sc)
    facts = {f for a in sc['actions'] for f in a['requires'] + a['gives']}
    fm = {f:f'renamed-{i}' for i,f in enumerate(sorted(facts))}
    cm = {c:f'control-{i}' for i,c in enumerate(sc['controls'])}
    renamed['start'] = [fm[f] for f in sc['start']]
    renamed['goal'] = fm[sc['goal']]
    renamed['controls'] = {cm[c]:v for c,v in reversed(list(sc['controls'].items()))}
    for i,a in enumerate(renamed['actions']):
        a.update(id=f'z-{i}', desc='different description', requires=[fm[f] for f in reversed(a['requires'])],
                 gives=[fm[f] for f in a['gives']], control=cm.get(a.get('control')))
    renamed['actions'].reverse()
    renamed['name'] = 'irrelevant name'
    assert structure_key(sc) == structure_key(renamed)
    for control in renamed['controls'].values():
        control['active'] = not control['active']
    assert structure_key(sc) == structure_key(renamed)


def test_small_splits_reproduce_and_do_not_overlap(tmp_path):
    specs = {'train': (20,(3,4,5)), 'test_same': (10,(3,4,5)), 'test_longer': (10,(6,7,8))}
    first = build(tmp_path/'first',specs,seed=14)
    second = build(tmp_path/'second',specs,seed=14)
    assert first == second
    seen = set()
    for split,(count,depths) in specs.items():
        rows = [json.loads(line) for line in (tmp_path/'first'/f'{split}.jsonl').read_text().splitlines()]
        assert len(rows) == count
        assert sum(not row['solvable'] for row in rows) == round(count * .2)
        for row in rows:
            assert row['structure_key'] not in seen
            seen.add(row['structure_key'])
            assert row['shortest_length'] in depths if row['solvable'] else row['shortest_length'] is None
            text = row['prompt'][0]['content']
            assert not any(key in text for key in ['solvable', 'shortest_length', 'incident_path', 'seed'])


def test_full_splits_exist_have_required_counts_and_no_structural_overlap():
    root = Path(__file__).parent/'data'
    seen = {structure_key(load(p)) for p in (Path(__file__).parent/'scenarios').glob('*.yaml')}
    for split,count,depths in [('train',5000,{3,4,5}),('test_same',500,{3,4,5}),('test_longer',500,{6,7,8})]:
        rows = [json.loads(line) for line in (root/f'{split}.jsonl').read_text().splitlines()]
        assert len(rows) == count
        assert sum(not row['solvable'] for row in rows) == count//5
        for row in rows:
            key = structure_key(row['graph'])
            assert key == row['structure_key'] and key not in seen
            seen.add(key)
            assert reachable(row['graph']) == row['solvable']
            path = shortest_path(row['graph'])
            assert (len(path) if path is not None else None) == row['shortest_length']
            if path:
                assert len(path) in depths and verify(row['graph'], path)[0]


def test_unpruned_walk_does_not_remove_padding():
    sc = dict(start=['s'],goal='g',controls={},actions=[
        dict(id='decoy',requires=['s'],gives=['dead']),dict(id='goal',requires=['s'],gives=['g'])])
    class First:
        def choice(self, options): return options[0]
    path = random_walk(sc,None,First(),prune=False)
    assert path == ['decoy','goal']
    assert score(sc,path) == 0


def test_no_identical_puzzle_in_two_files():
    root = Path(__file__).parent / 'data'
    seen = {}
    for split in ('train', 'test_same', 'test_longer'):
        for line in (root / f'{split}.jsonl').read_text().splitlines():
            row = json.loads(line)
            for key in (json.dumps(row['graph'], sort_keys=True), row['prompt'][0]['content']):
                assert seen.setdefault(key, split) == split


def test_committed_data_matches_the_current_generator():
    root = Path(__file__).parent / 'data'
    for split in ('train', 'test_same', 'test_longer'):
        for line in (root / f'{split}.jsonl').read_text().splitlines():
            row = json.loads(line)
            assert row['graph'] == hard_synthetic(row['seed'], row['depth'])
            assert row['prompt'] == [{'role': 'user', 'content': describe(row['graph'])}]


def test_generator_is_identical_in_a_new_process():
    code = 'import json; from train_env import hard_synthetic; print(json.dumps(hard_synthetic(41, 7)))'
    outputs = {subprocess.run([sys.executable, '-c', code], cwd=Path(__file__).parent, check=True,
                              capture_output=True, text=True,
                              env={**os.environ, 'PYTHONHASHSEED': str(h)}).stdout for h in (1, 2, 3)}
    assert len(outputs) == 1
