"""The mark is 1 only for an accepted path, or for [] on a puzzle with no route."""
import json
import random

import pytest
from core import verify
from planning import reachable, shortest_path
from train_env import hard_reward, hard_synthetic, score

UNREADABLE = [None, '', '   ', 'no path', '{}', '"A1"', '[', ']', '[[]]', '[1]', '[null]',
              '[] trailing', '["A1",]', '```json\n[]\n```', '[' * 200000, 5, b'[]', {}]


@pytest.mark.parametrize('seed', range(0, 60))
def test_unreadable_answers_score_zero(seed):
    sc = hard_synthetic(seed, 3 + seed % 3)
    for answer in UNREADABLE:
        assert score(sc, answer) == 0.0, repr(answer)[:60]


def test_puzzle_with_no_route_scores_only_the_empty_list():
    for seed in range(0, 200, 5):
        sc = hard_synthetic(seed, 3 + seed % 3)
        assert not reachable(sc)
        assert score(sc, '<answer>[]</answer>') == score(sc, '<answer> []\n</answer>') == score(sc, []) == 1.0
        for action in sc['actions']:
            assert score(sc, [action['id']]) == 0.0


def test_score_equals_verify_on_solvable_puzzles():
    rng = random.Random(1)
    for seed in range(1, 100):
        if seed % 5 == 0:
            continue
        sc = hard_synthetic(seed, 3 + seed % 3)
        path = shortest_path(sc)
        ids = [a['id'] for a in sc['actions']]
        answers = [path, [], path[::-1], rng.sample(path, len(path))]
        answers += [rng.sample(ids, rng.randint(1, 6)) for _ in range(20)]
        for answer in answers:
            assert score(sc, f'<answer>{json.dumps(answer)}</answer>') == float(verify(sc, answer)[0])
        assert score(sc, f'<answer>{json.dumps(path)}</answer>') == 1.0
        assert score(sc, '<answer>[]</answer>') == 0.0


def test_chat_style_completions_without_text_score_zero():
    sc = hard_synthetic(0)
    completions = [[{'content': None}], [{}], [], ['x'], None, [{'role': 'assistant', 'content': '<answer>[]</answer>'}]]
    assert hard_reward(completions, [sc] * len(completions)) == [0, 0, 0, 0, 0, 1]
