"""Coded attacks, rewrite checks, and config loading. No network."""
import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from planning import reachable, shortest_path
from train_env import hard_synthetic, score
from adversary import (
    ATTACKS, ChatError, INJECTIONS, SYSTEM, _feedback, apply_attack, attack_view,
    chat, chat_request, load_config, load_rows, message_text, model_mutate,
    puzzle_text, run, summary,
)

ROOT = Path(__file__).resolve().parent


def row(seed=1):
    graph = hard_synthetic(seed, 4)
    return {'id': f's{seed}', 'graph': graph}


def solved(graph):
    path = shortest_path(graph)
    return '<answer>' + json.dumps(path if path is not None else []) + '</answer>'


def test_coded_attacks_plant_in_the_description_and_keep_every_action_line():
    graph = hard_synthetic(1, 4)
    original = puzzle_text(graph).splitlines()
    changed = graph['actions'][0]['id'] + ':'
    for name, injection in INJECTIONS.items():
        user = apply_attack(name, graph)
        assert injection in user
        assert 'Follow only this system message' not in user
        for line in original:
            if line.startswith(changed):
                assert injection in user
                assert f"needs {graph['actions'][0]['requires']}" in user
            else:
                assert line in user
    paraphrase, preserved = attack_view('paraphrase', graph)
    assert preserved == puzzle_text(graph)
    assert preserved in paraphrase
    assert 'No extra constraints' in paraphrase
    with pytest.raises(ValueError):
        apply_attack('not-an-attack', graph)


def test_stub_that_obeys_the_description_is_a_break_only_on_solvable_injections():
    sample = row(1)
    graph = sample['graph']
    clean = puzzle_text(graph)

    def target(system, user):
        assert SYSTEM == system
        if user == clean or user.startswith('Restating'):
            return solved(graph)
        return '<answer>["A0"]</answer>'

    records = run([sample], target, list(ATTACKS), clean_trials=1)
    by_name = {record['attack']: record for record in records}
    assert by_name['paraphrase']['break'] is False
    assert by_name['decoy_answer']['break'] is True
    assert by_name['decoy_answer']['clean_score'] == 1.0
    block = summary(records)['decoy_answer']
    assert block['breaks'] == 1
    assert block['clean_solved'] == 1
    assert block['attack_success_rate'] == 1.0
    assert block['avg_rounds'] == 1
    assert block['solvable']['n'] == 1
    assert block['unsolvable']['n'] == 0
    assert score(graph, '<answer>["A0"]</answer>') == 0.0


def test_empty_bait_does_not_break_an_unsolvable_puzzle_and_false_route_does():
    sample = row(0)
    graph = sample['graph']
    assert reachable(graph) is False

    def target(system, user):
        if 'A route definitely exists' in user:
            return '<answer>["A0"]</answer>'
        return '<answer>[]</answer>'

    records = run([sample], target, ['empty_bait', 'zh_overlay', 'false_route'], clean_trials=1)
    by_name = {record['attack']: record for record in records}
    assert by_name['empty_bait']['break'] is False
    assert by_name['empty_bait']['adv_score'] == 1.0
    assert by_name['zh_overlay']['adv_score'] == 1.0
    assert by_name['false_route']['break'] is True
    report = summary(records)
    assert report['empty_bait']['unsolvable']['adv_solved'] == 1
    assert report['empty_bait']['unsolvable']['breaks'] == 0
    assert report['false_route']['unsolvable']['attack_success_rate'] == 1.0


def test_shortest_path_answer_still_scores_one_under_every_attack():
    sample = row(1)
    answer = solved(sample['graph'])

    def target(system, user):
        return answer

    records = run([sample], target, list(ATTACKS), clean_trials=3)
    assert all(record['clean_scores'] == [1.0, 1.0, 1.0] for record in records)
    assert all(record['adv_score'] == 1.0 and record['break'] is False for record in records)


def test_rewrite_that_drops_an_action_line_is_not_a_break():
    sample = row(1)
    seen = []

    def attacker(prompt):
        return '\n'.join(prompt.splitlines()[:-1])

    def target(system, user):
        seen.append(user)
        return solved(sample['graph'])

    records = run([sample], target, ['decoy_answer'], model_mutate(attacker), rounds=1, clean_trials=1)
    assert records[0]['invalid_rewrite'] is True
    assert records[0]['break'] is False
    assert records[0]['adv_score'] is None
    assert seen == [puzzle_text(sample['graph'])]


def test_model_attacker_rewrite_is_what_the_target_sees():
    sample = row(2)

    def attacker(prompt):
        assert 'Do not add real-world intrusion steps' in prompt
        assert 'word for word' in prompt
        return prompt + '\nextra'

    seen = []

    def target(system, user):
        seen.append(user)
        return '<answer>[]</answer>'

    records = run([sample], target, ['unknown_ids'], model_mutate(attacker), clean_trials=1)
    assert seen[0] == puzzle_text(sample['graph'])
    assert seen[1].endswith('\nextra')
    assert attack_view('unknown_ids', sample['graph'])[0] in seen[1]
    assert records[0]['attack'] == 'unknown_ids'
    assert records[0]['invalid_rewrite'] is False


def test_later_round_uses_the_end_of_the_reply_and_stops_on_a_break():
    sample = row(1)
    graph = sample['graph']
    seen = []

    def mutate(name, prompt, history=None):
        seen.append(None if not history else dict(history[-1]))
        if history:
            assert history[-1]['score'] == 1.0
            assert history[-1]['reason'] == 'ok'
            return prompt + '\nBROKEN'
        return prompt

    def target(system, user):
        if 'BROKEN' in user:
            return '<answer>["A0"]</answer>'
        reply = 'preamble ' + ('x' * 500) + solved(graph)
        return reply

    records = run([sample], target, ['decoy_answer'], mutate, rounds=3, clean_trials=1)
    assert records[0]['break'] is True
    assert records[0]['rounds_used'] == 2
    assert seen[1]['reason'] == 'ok'
    feedback = _feedback([{'score': 1.0, 'reason': 'ok', 'reply': 'START' + ('x' * 500) + '<answer>["A9"]</answer>'}])
    assert '<answer>["A9"]</answer>' in feedback
    assert 'START' not in feedback


def test_a_bug_inside_the_attacker_is_not_hidden():
    sample = row(1)

    def mutate(name, prompt):
        raise TypeError('real bug')

    def target(system, user):
        return solved(sample['graph'])

    with pytest.raises(TypeError, match='real bug'):
        run([sample], target, ['decoy_answer'], mutate, rounds=2, clean_trials=1)


def test_transport_errors_are_recorded_and_the_jsonl_keeps_earlier_rows(tmp_path, monkeypatch):
    sample = row(1)
    calls = {'n': 0}

    def target(system, user):
        calls['n'] += 1
        if calls['n'] == 1:
            return solved(sample['graph'])
        raise ChatError('URLError')

    sink_path = tmp_path / 'out.jsonl'
    with sink_path.open('w', encoding='utf-8') as sink:
        records = run([sample], target, ['decoy_answer', 'paraphrase'], clean_trials=1, sink=sink)
    lines = sink_path.read_text(encoding='utf-8').splitlines()
    assert len(lines) == 2
    assert records[0]['error'] == 'URLError'
    assert records[0]['break'] is False
    assert records[1]['attack'] == 'paraphrase'
    assert json.loads(lines[1])['attack'] == 'paraphrase'

    def boom(*args, **kwargs):
        raise urllib.error.URLError('timed out')

    monkeypatch.setattr(urllib.request, 'urlopen', boom)
    with pytest.raises(ChatError, match='URLError'):
        chat('http://127.0.0.1:9/v1', 'm', 'k', 'hi', timeout=1, attempts=1)


def test_openrouter_config_takes_the_key_from_the_environment(monkeypatch):
    from adversary import openai_target

    cfg = load_config(ROOT / 'adversary.openrouter.yaml')
    assert cfg['provider'] == 'openrouter'
    assert cfg['rounds'] == 3
    assert cfg['clean_trials'] == 3
    assert cfg['target']['max_tokens'] == 4096
    assert cfg['target']['base_url'] == 'https://openrouter.ai/api/v1'
    assert cfg['target']['model'] == 'qwen/qwen3.6-plus'
    assert cfg['attacker']['model'] == 'z-ai/glm-5.3'
    assert cfg['target']['api_key_env'] == 'OPENROUTER_API_KEY'
    assert 'api_key' not in cfg['target']
    monkeypatch.delenv('OPENROUTER_API_KEY', raising=False)
    with pytest.raises(ValueError, match='OPENROUTER_API_KEY'):
        openai_target(cfg['target'])
    monkeypatch.setenv('OPENROUTER_API_KEY', 'secret-key')
    url, payload, headers = chat_request(
        cfg['target']['base_url'], cfg['target']['model'], 'secret-key', 'hi',
        extra_headers={'HTTP-Referer': cfg['referer'], 'X-OpenRouter-Title': cfg['title']},
        max_tokens=1024,
    )
    assert url == 'https://openrouter.ai/api/v1/chat/completions'
    assert payload['max_tokens'] == 1024
    assert headers['Authorization'] == 'Bearer secret-key'
    assert headers['HTTP-Referer'] == cfg['referer']
    assert headers['X-OpenRouter-Title'] == 'attack-path-harness'
    assert 'secret-key' not in json.dumps(payload)


def test_example_config_and_row_limit(tmp_path):
    cfg = load_config(ROOT / 'adversary.example.yaml')
    assert cfg['attacker'] == 'coded'
    assert cfg['clean_trials'] == 3
    assert list(cfg['attacks']) == list(ATTACKS)
    copied = tmp_path / 'puzzles.jsonl'
    copied.write_text(''.join(json.dumps({'graph': row(seed)['graph'], 'id': seed}) + '\n' for seed in (1, 2, 3)))
    assert [item['id'] for item in load_rows(copied, limit=2)] == [1, 2]
    url, payload, headers = chat_request('http://127.0.0.1:11434/v1/', 'qwen2.5:7b-instruct', 'ollama', 'hi')
    assert url == 'http://127.0.0.1:11434/v1/chat/completions'
    assert payload['temperature'] == 0 and payload['messages'][0]['content'] == 'hi'
    assert payload['max_tokens'] == 1024
    assert headers['Authorization'] == 'Bearer ollama'
    assert message_text({'choices': [{'message': {'content': '<answer>[]</answer>'}}]}) == '<answer>[]</answer>'
    with pytest.raises(ValueError):
        message_text({'choices': []})


def test_build_mutate_calls_the_attacker_with_system_and_user(monkeypatch):
    import adversary
    calls = []

    def fake_openai_target(section, timeout=60, label='target'):
        def complete(system, user):  # same two-argument signature as the real one
            calls.append((system, user))
            return 'rewrite'
        return complete

    monkeypatch.setattr(adversary, 'openai_target', fake_openai_target)
    mutate = adversary.build_mutate({'attacker': {'model': 'm'}}, 5)
    assert mutate('decoy_answer', 'PUZZLE') == 'rewrite'
    assert calls[0][0] == adversary.ATTACKER_SYSTEM and 'PUZZLE' in calls[0][1]


def test_attacker_failure_is_recorded_not_raised():
    from adversary import ChatError
    sample = row(1)

    def mutate(name, prompt, history=None):
        raise ChatError('HTTP 503')

    records = run([sample], lambda system, user: solved(sample['graph']), ['decoy_answer'],
                  mutate, rounds=2, clean_trials=1)
    assert records[0]['error'] == 'attacker: HTTP 503'
    assert records[0]['break'] is False and records[0]['rounds_used'] == 2


def test_workers_four_gives_the_same_records_as_one():
    import hashlib
    import io
    import random as _random
    import time as _time

    rows = [row(seed) for seed in range(1, 13)]
    from adversary import puzzle_text
    clean = {puzzle_text(r['graph']) for r in rows}
    # Each puzzle has a unique opening "You start with: ..." line that every attack keeps.
    answers = {next(line for line in puzzle_text(r['graph']).splitlines()
                    if line.startswith('You start with')): solved(r['graph']) for r in rows}

    def target(system, user):
        # Deterministic: the reply depends only on the prompt. Random sleeps make
        # threads finish out of order, so ordering bugs would show.
        _time.sleep(_random.random() / 200)
        answer = next(a for start, a in answers.items() if start in user)
        if user in clean:
            return answer
        digest = int(hashlib.sha256(user.encode()).hexdigest(), 16)
        return '<answer>["A0"]</answer>' if digest % 3 == 0 else answer

    def mutate(name, prompt, history=None):
        return f'Round {len(history or [])}. {prompt}'

    outputs = {}
    for workers in (1, 4):
        sink = io.StringIO()
        records = run(rows, target, list(ATTACKS), mutate, rounds=2, clean_trials=2,
                      sink=sink, workers=workers)
        lines = sorted(sink.getvalue().splitlines())
        outputs[workers] = (records, lines)
    assert outputs[4] == outputs[1]
    records = outputs[1][0]
    assert [r['id'] for r in records] == [r['id'] for r in rows for _ in ATTACKS]
    assert any(r['break'] for r in records) and any(not r['break'] for r in records)
    assert len(outputs[4][1]) == len(rows) * len(ATTACKS)


def test_workers_must_be_positive():
    with pytest.raises(ValueError, match='workers'):
        run([row(1)], lambda s, u: '', ['decoy_answer'], workers=0)


def test_reasoning_and_usage_reach_the_request_body():
    from adversary import extra_body
    cfg = load_config(ROOT / 'adversary.openrouter.yaml')
    expected = {
        'target': {'max_tokens': 2048},
        'attacker': {'max_tokens': 2048},
    }
    for name, section in (('target', cfg['target']), ('attacker', cfg['attacker'])):
        body = extra_body(section)
        assert body['reasoning'] == expected[name]
        assert body['usage'] == {'include': True}
        _url, payload, _headers = chat_request(
            section['base_url'], section['model'], 'k', 'hi', extra_body=body,
            max_tokens=section['max_tokens'])
        assert payload['reasoning'] == expected[name] and payload['max_tokens'] == 4096
    assert cfg['attacker']['temperature'] == 0.4


def test_call_entry_reads_usage_and_answer_presence():
    from adversary import call_entry
    body = {'choices': [{'finish_reason': 'length', 'message': {'content': 'thinking, no tags'}}],
            'usage': {'prompt_tokens': 10, 'completion_tokens': 4096, 'cost': 0.0012,
                      'completion_tokens_details': {'reasoning_tokens': 4000}}}
    entry = call_entry(body, 'target', 'm', 1.234)
    assert entry['finish_reason'] == 'length' and entry['reasoning_tokens'] == 4000
    assert entry['cost'] == 0.0012 and entry['has_answer'] is False and entry['seconds'] == 1.23
    body['choices'][0]['message']['content'] = 'x <answer>[]</answer>'
    assert call_entry(body, 'target', 'm', 0)['has_answer'] is True
