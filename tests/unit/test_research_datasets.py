import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import pytest
from pydantic import ValidationError
from testbed.research import (Facility, Fact, Label, Prediction, Threat, decide,
                              export_evaluation, read_jsonl, score_predictions, sha,
                              validate_bundle)

DIRECTORY=Path(__file__).resolve().parents[2]/'datasets'


def test_checked_in_bundle_and_repository_snapshot():
    data=validate_bundle(DIRECTORY,check_repository=True)
    assert {k:len(v) for k,v in data.items()} == {
        'd1_facilities':12,'d2_threats':156,'d3_ground_truth':156,'d4_adversary_intelligence':4}


def test_source_changes_do_not_silently_pass_integrity_validation(tmp_path):
    shutil.copytree(DIRECTORY,tmp_path/'datasets')
    path=tmp_path/'datasets/d1_facilities.jsonl'
    path.write_text(path.read_text()+'\n')
    with pytest.raises(ValueError,match='digest mismatch'):
        validate_bundle(tmp_path/'datasets')


def test_reference_model_preserves_known_limits_and_unknowns():
    data=validate_bundle(DIRECTORY)
    reference=next(f for f in data['d1_facilities'] if f.kind=='configured_reference')
    labels={g.threat_id:g.label for g in data['d3_ground_truth'] if g.facility_id==reference.id}
    assert labels['TH-001']=='mitigated'
    assert labels['TH-007']=='accepted_lab_risk'  # HTTP is not encrypted by RSA token signatures.
    assert labels['TH-010']=='not_applicable'    # This worker only generates synthetic data.
    assert labels['TH-012']=='not_assessed'      # No fabricated extraction-resistance result.
    assert labels['TH-013']=='out_of_scope'      # Docker does not validate a physical facility.
    threat=Threat.model_validate({**next(t for t in json.loads((DIRECTORY/'threat_seed.json').read_text()) if t['id']=='TH-010'),'schema_version':'2.0.0'})
    changed=reference.model_copy(deep=True)
    changed.facts['training.external_data_enabled']=Fact(status='PRESENT',value=True,origin='synthetic_assumption',evidence=['unit-case'])
    assert decide(changed,threat)=='not_assessed' # Missing screening evidence cannot establish safety.


def test_prompt_export_omits_ground_truth_and_credential_fields(tmp_path):
    result=export_evaluation(DIRECTORY,tmp_path)
    assert result['cases']==6
    rows=[json.loads(x) for x in (tmp_path/'evaluation_inputs.jsonl').read_text().splitlines()]
    assert all(set(r)=={'facility','knowledge'} for r in rows)
    assert all(set(r['knowledge'])=={'d2_threats','d4_adversary_intelligence'} for r in rows)
    assert all(r['facility']['split']=='test' for r in rows)
    text=(tmp_path/'evaluation_inputs.jsonl').read_text()
    assert 'expected_finding' not in text and 'GT-FAC-' not in text and 'd3_ground_truth' not in text
    assert (tmp_path/'private/ground_truth.jsonl').stat().st_mode & 0o777 == 0o600


def test_scorer_counts_missing_predictions_and_rejects_duplicates():
    expected=[g for g in validate_bundle(DIRECTORY)['d3_ground_truth'] if g.split=='test']
    predictions=[Prediction(id=g.id,label=g.label) for g in expected]
    assert score_predictions(expected,predictions)['label_accuracy']==1
    assert score_predictions(expected,[])['missing']==len(expected)
    assert score_predictions(expected,[])['label_accuracy']==0
    with pytest.raises(ValueError,match='Duplicate'):
        score_predictions(expected,predictions+[predictions[0]])
    with pytest.raises(ValidationError):
        Prediction(id=expected[0].id,label='definitely_secure')


def test_prompt_export_removes_oracle_rules_and_scenario_changes(tmp_path):
    export_evaluation(DIRECTORY, tmp_path)
    for line in (tmp_path / 'evaluation_inputs.jsonl').read_text().splitlines():
        row = json.loads(line)
        assert not {'changes', 'changes_from'} & row['facility'].keys()
        for threat in row['knowledge']['d2_threats']:
            assert not {'preconditions', 'unsafe_when', 'accepted_in_local_lab',
                        'reference_out_of_scope'} & threat.keys()
    original = validate_bundle(DIRECTORY)
    assert original['d2_threats'][0].unsafe_when is not None
    assert (tmp_path / 'private/ground_truth.jsonl').read_text()


def test_decide_cannot_run_on_exported_inputs(tmp_path):
    export_evaluation(DIRECTORY, tmp_path)
    rows = [json.loads(x) for x in (tmp_path / 'evaluation_inputs.jsonl').read_text().splitlines()]
    assert rows
    for row in rows:
        facility = Facility.model_validate(row['facility'])  # still a usable facility description
        for exported in row['knowledge']['d2_threats']:
            # The exported threat cannot be rebuilt into a Threat: its rule fields are gone.
            with pytest.raises(ValidationError) as error:
                Threat.model_validate(exported)
            missing = {e['loc'][0] for e in error.value.errors() if e['type'] == 'missing'}
            assert {'preconditions', 'unsafe_when'} <= missing
            # Running the oracle directly on the exported data fails instead of producing a label.
            with pytest.raises(AttributeError):
                decide(facility, SimpleNamespace(**exported))
            # The rule fields cannot be smuggled back in through defaults either.
            assert not hasattr(SimpleNamespace(**exported), 'reference_out_of_scope')
    # Sanity check: the same oracle still works on the private, unexported records.
    data = validate_bundle(DIRECTORY)
    assert decide(data['d1_facilities'][0], data['d2_threats'][0]) in Label.__args__


def test_facility_family_split_isolation_and_unknown_reference(tmp_path):
    shutil.copytree(DIRECTORY,tmp_path/'datasets')
    path=tmp_path/'datasets/d1_facilities.jsonl'
    rows=[json.loads(x) for x in path.read_text().splitlines()]
    rows[1]['split']='test'
    path.write_text(''.join(json.dumps(x)+'\n' for x in rows))
    manifest=tmp_path/'datasets/manifest.json'
    meta=json.loads(manifest.read_text());meta['sha256'][path.name]=sha(path)
    manifest.write_text(json.dumps(meta))
    with pytest.raises(ValueError,match='split leakage'):
        validate_bundle(tmp_path/'datasets')


def test_json_schemas_publish_all_dataset_record_types():
    for file in (DIRECTORY/'schemas').glob('*.schema.json'):
        schema=json.loads(file.read_text())
        assert schema['additionalProperties'] is False
        assert 'id' in schema['required']


def test_four_contract_gaps_are_explicit_and_linked():
    data=validate_bundle(DIRECTORY)
    facility=data['d1_facilities'][0]
    assert all(f.status in {'PRESENT','ABSENT','UNKNOWN'} for f in facility.facts.values())
    assert all((f.status=='UNKNOWN') == (f.value is None) for f in facility.facts.values())
    scenarios=data['d2_threats']
    assert len(scenarios)==len(data['d1_facilities'])*13
    assert all(s.facility_id and s.relevant_asset_refs and s.trust_boundary in
        next(f for f in data['d1_facilities'] if f.id==s.facility_id).boundaries for s in scenarios)
    assert all(g.scenario_id and g.expected_asset_refs for g in data['d3_ground_truth'])
    assert all(a.attribution_confidence=='unknown' and a.publication_date is None
        and a.attribution_confidence_basis for a in data['d4_adversary_intelligence'])


def test_fact_state_rejects_missing_or_contradictory_values():
    with pytest.raises(ValidationError):
        Fact(status='UNKNOWN',value=False,origin='unknown',evidence=['case'])
    with pytest.raises(ValidationError):
        Fact(status='ABSENT',value=True,origin='synthetic_assumption',evidence=['case'])
