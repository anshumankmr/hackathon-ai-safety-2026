"""Research-integrity checks: reject altered evidence and inflated evaluation."""
import hashlib
import json
import pathlib

import pytest

from src.evaluation.scoring import evaluate
from src.experiments.pipeline import assess, run
from src.retrieval.local import LocalIndex
from src.verifier.evidence import verify_run


def make_fixture(tmp_path):
    root = tmp_path / 'run'
    root.mkdir()
    records = {
        'summary.json': {'run_id': 'fixture-run'},
        'd1_runtime_before.json': [], 'd1_runtime_after.json': [],
        'implementation_hashes.json': {},
    }
    for name, content in records.items():
        (root / name).write_text(json.dumps(content))
    lines = {
        'd2_executed_scenarios.jsonl': [{'scenario_id': 'test.py::test_role'}],
        'd3_observed_results.jsonl': [dict(scenario_id='test.py::test_role', phase=p, outcome='passed') for p in ['setup', 'call', 'teardown']],
        'observations.jsonl': [dict(scenario_id='test.py::test_role', protocol='http', status=403)],
    }
    for name, content in lines.items():
        (root / name).write_text(''.join(json.dumps(r) + '\n' for r in content))
    refresh_hashes(root)
    return root


def refresh_hashes(root):
    (root / 'checksums.json').write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in root.iterdir() if p.name != 'checksums.json'}))


def test_tampered_evidence_is_rejected(tmp_path):
    root = make_fixture(tmp_path)
    verify_run(root)
    (root / 'observations.jsonl').write_text('{}\n')
    with pytest.raises(ValueError, match='hash mismatch'):
        verify_run(root)


def test_missing_execution_is_not_accepted_as_pass(tmp_path):
    root = make_fixture(tmp_path)
    path = root / 'd3_observed_results.jsonl'
    path.write_text('\n'.join(line for line in path.read_text().splitlines() if '"call"' not in line))
    refresh_hashes(root)
    with pytest.raises(ValueError, match='Missing execution'):
        verify_run(root)


def test_scoring_penalizes_missing_and_rejects_duplicates():
    reference = [dict(scenario_id='a', label='control_observed'), dict(scenario_id='b', label='known_limitation')]
    prediction = [dict(scenario_id='a', label='control_observed')]
    assert evaluate(reference, prediction)['accuracy'] == .5
    assert evaluate(reference, [])['accuracy'] == 0
    with pytest.raises(ValueError):
        evaluate(reference, prediction * 2)
    with pytest.raises(ValueError):
        evaluate(reference, [dict(scenario_id='unknown', label='control_observed')])


def test_failures_and_unknown_rules_do_not_become_security_assurance():
    phases = [dict(phase=p, outcome='passed') for p in ['setup', 'call', 'teardown']]
    assert assess(phases, None) == 'not_assessed'
    assert assess(phases, {'passed_label': 'known_limitation'}) == 'known_limitation'
    phases[-1]['outcome'] = 'failed'
    assert assess(phases, {'passed_label': 'control_observed'}) == 'investigation_required'


def test_end_to_end_separates_answers_and_resolves_sources(tmp_path):
    root = make_fixture(tmp_path)
    kb = tmp_path / 'kb'
    (kb / 'nist').mkdir(parents=True)
    (kb / 'nist/records.jsonl').write_text(json.dumps(dict(source_id='nist_sp800_53', reference_id='ac-3',
        content_hash='0'*64, title='Access Enforcement', description=None)) + '\n')
    index = LocalIndex(kb)
    assert index.search('access')[0]['reference_id'] == 'ac-3'
    with pytest.raises(ValueError):
        index.exact('nist_sp800_53', 'invented')
    rules = tmp_path / 'rules.yaml'
    rules.write_text('rules:\n- scenario_function: test_role\n  source_id: nist_sp800_53\n  reference_id: ac-3\n'
                     '  passed_label: control_observed\n  title: Access enforcement\n  rationale: Fixture only\n  recommendation: Inspect permissions\n')
    output = tmp_path / 'result'
    result = run(root, output, kb, rules)
    assert result['counts'] == {'control_observed': 1}
    inputs = (output / 'evaluation_inputs.jsonl').read_text()
    assert 'control_observed' not in inputs and 'passed_label' not in inputs
    assert json.loads((output / 'evaluation.json').read_text())['status'] == 'not_evaluated'
    assert (output / 'private/reference_outcomes.jsonl').stat().st_mode & 0o777 == 0o600
    with pytest.raises(FileExistsError):
        run(root, output, kb, rules)
