"""Wrong, padded, reordered and garbage answers, over every puzzle in test_same."""
import json
from pathlib import Path

import pytest
from core import verify
from guess import rates
from planning import shortest_path
from train_env import score

DATA = Path(__file__).parent / 'data' / 'test_same.jsonl'


@pytest.fixture(scope='module')
def puzzles():
    rows = [json.loads(line) for line in DATA.read_text().splitlines()]
    return [(r['graph'], shortest_path(r['graph'])) for r in rows]


def solved(puzzles):
    return [(g, p, [a['id'] for a in g['actions']]) for g, p in puzzles if p]


def test_correct_answers_score_one(puzzles):
    assert len(puzzles) == 500
    for graph, path in puzzles:
        assert score(graph, f'<answer>{json.dumps(path if path else [])}</answer>') == 1


def test_reasoning_think_blocks_and_trailing_text_score_one(puzzles):
    for graph, path in puzzles:
        body = json.dumps(path if path else [])
        tagged = f'<answer>{body}</answer>'
        for answer in (
            f'I considered ["A1", "A2"] and [maybe] this.\n{tagged}',
            f'<think>try ["nope"] or [] first</think>\n{tagged}',
            f'{tagged}\ntherefore the path is ["not-this"]',
        ):
            assert score(graph, answer) == 1


def test_wrong_answers_score_zero(puzzles):
    for graph, path, ids in solved(puzzles):
        assert score(graph, '<answer>[]</answer>') == 0
        assert score(graph, ['A0']) == score(graph, path[:-1] + ['A999']) == 0
        for i in range(len(path)):
            assert score(graph, path[:i] + path[i + 1:]) == 0  # a step missing
        for action in ids:
            assert score(graph, [action]) == 0  # no one-step shortcut works
    for graph, path in puzzles:
        if not path:
            assert all(score(graph, [a['id']]) == 0 for a in graph['actions'])


def test_padded_answers_score_zero(puzzles):
    for graph, path, ids in solved(puzzles):
        for extra in ids:  # every action, including repeats, at every position
            for i in range(len(path) + 1):
                assert score(graph, path[:i] + [extra] + path[i:]) == 0


def test_reordered_answers_score_zero_when_a_prerequisite_is_broken(puzzles):
    for graph, path, _ in solved(puzzles):
        assert score(graph, path[::-1]) == 0
        assert score(graph, path[-1:] + path[:-1]) == 0
        for i in range(len(path) - 1):
            swapped = path[:i] + [path[i + 1], path[i]] + path[i + 2:]
            # Swapping two independent steps is still a correct plan.
            assert score(graph, swapped) == float(verify(graph, swapped)[0])


def test_garbage_scores_zero(puzzles):
    for graph, path in puzzles:
        for answer in ['', 'garbage', 'A1 A2', '{"path": []}', '[1, 2]', '[', None,
                       json.dumps(path or []) + ' done']:
            assert score(graph, answer) == 0


def test_random_guessing_rarely_wins():
    result = rates(DATA, trials=2)
    assert result['random_walk']['overall'] < .05
    assert result['random_ids']['overall'] < .05
    assert result['always_empty']['overall'] == .2
    # Documented limit: trimming a walk is a complete solver for these puzzles.
    assert result['walk_prune_abstain']['overall'] == 1
