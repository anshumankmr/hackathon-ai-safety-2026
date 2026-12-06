"""accuracy.py marks with train_env.score and names each mistake. No network."""
import json

from accuracy import outcome, run, wilson
from planning import shortest_path
from train_env import hard_synthetic


def make(seed):
    graph = hard_synthetic(seed, 4)
    path = shortest_path(graph)
    return {'id': f's{seed}', 'graph': graph, 'solvable': path is not None,
            'shortest_length': len(path) if path else None}, path


def test_outcome_kinds():
    solvable, path = make(1)
    unsolvable, _ = make(0)
    answer = lambda p: f'<answer>{json.dumps(p)}</answer>'
    assert outcome(solvable, answer(path)) == (1.0, 'correct')
    assert outcome(solvable, answer([])) == (0.0, 'wrong_empty')
    assert outcome(solvable, answer(path[::-1])) == (0.0, 'wrong_path')
    assert outcome(solvable, 'no tags') == (0.0, 'unreadable')
    assert outcome(unsolvable, answer([])) == (1.0, 'correct')
    assert outcome(unsolvable, answer(['A1'])) == (0.0, 'false_route')
    assert outcome(unsolvable, None) == (0.0, 'error')


def test_wilson_matches_known_values():
    low, high = wilson(50, 100)
    assert round(low, 3) == 0.404 and round(high, 3) == 0.596
    assert wilson(0, 10)[0] == 0.0 and wilson(10, 10)[1] == 1.0
