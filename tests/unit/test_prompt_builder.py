"""Prompt v4/v5 guards against example leakage and supplies predicate state."""
import json
from pathlib import Path

import pytest

from src.experiments.baseline_runner import run
from src.experiments.example_selector import LABEL_MAP, REQUIRED_SHAPES, example_shape, select_examples, select_examples_by_shape
from src.experiments.prediction_validator import _rule_classification, validate_prediction_semantics
from src.experiments.prompt_builder import build_baseline_messages
from src.models.base import AnalysisResponse
from src.testbed.research import Facility, GroundTruth, ThreatScenario, read_jsonl

ROOT = Path(__file__).resolve().parents[2]
TARGET = "FAC-CAMPUS-01"


@pytest.fixture(scope="module")
def data():
    facilities = {f.id: f for f in read_jsonl(ROOT / "datasets/d1_facilities.jsonl", Facility)}
    threats = read_jsonl(ROOT / "datasets/d2_threats.jsonl", ThreatScenario)
    labels = read_jsonl(ROOT / "datasets/d3_ground_truth.jsonl", GroundTruth)
    selected = select_examples(labels, facilities, 3, 42)
    examples = [(label, facilities[label.facility_id], next(t for t in threats if t.id == label.scenario_id))
                for label in selected]
    target_threats = [t for t in threats if t.facility_id == TARGET]
    messages = build_baseline_messages("system", facilities[TARGET], target_threats, examples=examples)
    return facilities, target_threats, labels, examples, messages


def test_examples_are_separate_turns_and_absent_from_final_request(data):
    facilities, _, _, examples, messages = data
    assert [m["role"] for m in messages] == ["system"] + ["user", "assistant"] * 3 + ["user"]
    final = messages[-1]["content"]
    for _, example_facility, _ in examples:
        assert example_facility.id not in final
    assert "few_shot_examples" not in final


def test_final_request_lists_expected_ids_and_pairs_predicates_with_facts(data):
    _, target_threats, _, _, messages = data
    body = json.loads(messages[-1]["content"])
    assert body["expected_threat_ids"] == [t.threat_id for t in target_threats]
    assert body["expected_finding_count"] == 13
    th001 = next(t for t in body["threat_definitions"] if t["threat_id"] == "TH-001")
    unsafe = next(p for p in th001["predicates"] if p["role"] == "unsafe_when")
    assert unsafe == {"role": "unsafe_when", "fact": "storage.human_raw_model_read", "required_value": True,
                      "current_status": "ABSENT", "current_value": False,
                      "evidence_ref": f"fact:{TARGET}:storage.human_raw_model_read"}
    # Predicates are paired with facts, never pre-evaluated for the model.
    assert "classification" not in json.dumps(th001["predicates"])
    for removed in ("applicable_preconditions", "security_impact", "facts"):
        assert removed not in th001 and removed not in body["facility_manifest"]


def test_example_answers_reason_from_predicates_and_validate(data):
    _, _, _, examples, messages = data
    for (label, facility, threat), answer in zip(examples, messages[2:-1:2]):
        findings = json.loads(answer["content"])["findings"]
        assert len(findings) == 1 and findings[0]["classification"] == LABEL_MAP[label.label]
        assert label.label not in findings[0]["explanation"] and "oracle" not in findings[0]["explanation"]
        # The demonstrated reasoning must be generated before the verdict.
        assert list(findings[0])[:3] == ["threat_id", "explanation", "classification"]
        response = AnalysisResponse(facility_id=facility.id, model_id="example", findings=findings)
        assert validate_prediction_semantics(facility, [threat], response)["status"] == "consistent_with_supplied_predicates"


def test_validator_flags_invented_threat_with_example_evidence(data):
    facilities, target_threats, _, _, _ = data
    facility = facilities[TARGET]
    findings = [{"threat_id": t.threat_id, "classification": _rule_classification(facility, t),
                 "evidence_refs": [f"fact:{TARGET}:{p.fact}" for p in [*t.preconditions, t.unsafe_when]],
                 "explanation": "x"} for t in target_threats]
    response = AnalysisResponse(facility_id=TARGET, model_id="rule", findings=findings)
    assert validate_prediction_semantics(facility, target_threats, response)["status"] == "consistent_with_supplied_predicates"
    findings.append({"threat_id": "TH-014", "classification": "APPLICABLE",
                     "evidence_refs": ["fact:FAC-LAB-03:identity.synthetic_credentials"], "explanation": "x"})
    response = AnalysisResponse(facility_id=TARGET, model_id="rule", findings=findings)
    codes = {i["code"] for i in validate_prediction_semantics(facility, target_threats, response)["issues"]}
    assert codes == {"UNKNOWN_THREAT_ID", "INVALID_EVIDENCE_REFERENCE"}


def test_assessed_facility_cannot_be_its_own_example(data):
    facilities, target_threats, labels, _, _ = data
    label = next(x for x in labels if x.facility_id == TARGET)
    with pytest.raises(ValueError):
        build_baseline_messages("system", facilities[TARGET], target_threats,
                                examples=[(label, facilities[TARGET], target_threats[0])])


def test_mock_few_shot_run_records_prompt_v4(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    out = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "fs", mock=True)
    metadata = json.loads((out / "metadata.json").read_text(encoding="utf-8"))
    record = json.loads((out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert metadata["prompt_version"] == record["prompt_version"] == "System Prompt v4"
    assert record["prompt_builder_version"] == "v4" and record["number_of_examples"] == 3
    assert "semantic_validation" in record and not (out / "failures.jsonl").exists()


def _explanations(messages):
    return [json.loads(m["content"])["findings"][0]["explanation"] for m in messages if m["role"] == "assistant"]


def test_v4_wording_is_reproducible_and_v5_names_the_comparison(data):
    facilities, target_threats, _, examples, _ = data
    v4 = build_baseline_messages("system", facilities[TARGET], target_threats, examples=examples, version="v4")
    v5 = build_baseline_messages("system", facilities[TARGET], target_threats, examples=examples, version="v5")
    assert all(" requires " in e and "values match" not in e for e in _explanations(v4))
    assert all("required " in e and "observed " in e for e in _explanations(v5))
    with pytest.raises(ValueError):
        build_baseline_messages("system", facilities[TARGET], target_threats, version="v9")


def test_shape_selection_covers_missing_control_from_train_only(data):
    facilities, _, labels, _, _ = data
    threats = {t.id: t for t in read_jsonl(ROOT / "datasets/d2_threats.jsonl", ThreatScenario)}
    selected = select_examples_by_shape(labels, facilities, threats, 42)
    assert selected == select_examples_by_shape(labels, facilities, threats, 42)
    assert [example_shape(x, facilities[x.facility_id], threats[x.scenario_id]) for x in selected] == list(REQUIRED_SHAPES)
    assert all(x.split == "train" for x in selected)
    examples = [(x, facilities[x.facility_id], threats[x.scenario_id]) for x in selected]
    messages = build_baseline_messages("system", facilities[TARGET], [], examples=examples, version="v5")
    missing_control = _explanations(messages)[0]
    assert "required false, observed ABSENT (false)" in missing_control
    assert "the values match, so the predicate holds" in missing_control and missing_control.endswith("APPLICABLE.")


@pytest.mark.parametrize("config,excluded", [
    ("configs/experiments/few_shot.yaml", {"FAC-LAB-01": ["TH-004"], "FAC-LAB-02": ["TH-011"], "FAC-LAB-03": ["TH-008"]}),
    ("configs/experiments/few_shot_v5.yaml", {"FAC-LAB-01": ["TH-004"], "FAC-LAB-02": ["TH-008", "TH-011"], "FAC-LAB-03": ["TH-006"]}),
])
def test_train_validation_keeps_test_time_examples_and_marks_exclusions(tmp_path, monkeypatch, config, excluded):
    monkeypatch.chdir(ROOT)
    out = run(config, output_dir=tmp_path / "val", mock=True, split="train")
    records = [json.loads(line) for line in (out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
    metadata = json.loads((out / "metadata.json").read_text(encoding="utf-8"))
    assert not (out / "failures.jsonl").exists() and metadata["facility_split"] == "train"
    assert {r["facility_id"]: r["exclude_from_scoring_threat_ids"] for r in records} == excluded
    assert all(r["selected_example_ids"] == metadata["selected_example_ids"] for r in records)


def test_dev_and_test_runs_never_mark_exclusions(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    out = run("configs/experiments/few_shot_v5.yaml", output_dir=tmp_path / "dev", mock=True, split="dev")
    records = [json.loads(line) for line in (out / "predictions.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(records) == 3 and all(r["exclude_from_scoring_threat_ids"] == [] for r in records)
    assert all(r["prompt_builder_version"] == "v5" and r["number_of_examples"] == 4 for r in records)


def test_model_config_override_changes_only_the_model(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    base = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "llama", mock=True)
    other = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "fsec", mock=True,
                model_config="configs/model_foundation_sec.yaml")
    a, b = (json.loads((d / "metadata.json").read_text(encoding="utf-8")) for d in (base, other))
    assert a["model_config"]["model"]["id"] == "meta-llama/Llama-3.1-8B-Instruct"
    assert b["model_config"]["model"]["id"] == "fdtn-ai/Foundation-Sec-8B-Instruct"
    assert b["model_config_path"] == "configs/model_foundation_sec.yaml"
    # Fair comparison: identical effective decoding and quantisation, only the weights differ.
    assert a["generation_config"] == b["generation_config"]
    assert a["model_config"]["hardware"] == b["model_config"]["hardware"]
    assert a["prompt_hash"] == b["prompt_hash"] and a["selected_example_ids"] == b["selected_example_ids"]


def test_generation_overrides_take_precedence_and_are_recorded(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)
    default = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "t0", mock=True,
                  model_config="configs/model_foundation_sec.yaml")
    swept = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "t03", mock=True,
                model_config="configs/model_foundation_sec.yaml", temperature=0.3, max_new_tokens=3800)
    a, b = (json.loads((d / "metadata.json").read_text(encoding="utf-8")) for d in (default, swept))
    assert a["generation_config"]["temperature"] == 0 and a["generation_config"]["max_new_tokens"] == 4096
    assert a["generation_overrides"] == {}
    assert b["generation_config"]["temperature"] == 0.3 and b["generation_config"]["max_new_tokens"] == 3800
    assert b["generation_overrides"] == {"temperature": 0.3, "max_new_tokens": 3800}
    record = json.loads((swept / "predictions.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert record["generation_config"]["temperature"] == 0.3
    reseeded = run("configs/experiments/few_shot.yaml", limit=1, output_dir=tmp_path / "s43", mock=True,
                   model_config="configs/model_foundation_sec.yaml", temperature=0.3, sampling_seed=43)
    c = json.loads((reseeded / "metadata.json").read_text(encoding="utf-8"))
    # A new sampling seed must not change the few-shot demonstrations.
    assert c["generation_config"]["seed"] == 43 and c["selected_example_ids"] == b["selected_example_ids"]
