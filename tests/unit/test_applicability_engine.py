from pathlib import Path

import pytest
from pydantic import ValidationError

from src.generator.generate_facilities import generate_facilities
from src.generator.models import ControlEvidence, FacilityManifest
from src.verifier.applicability import evaluate_facility, evaluate_rule, load_rules

ROOT = Path(__file__).resolve().parents[2]
RULES = load_rules(ROOT / "rules/applicability_rules.yaml", ROOT / "taxonomy/security_controls.yaml")


def test_rule_positive_negative_unknown_and_contradiction():
    baseline = generate_facilities(5, 42)
    mfa_rule = next(rule for rule in RULES.rules if rule.rule_id == "AIDCSB-IAM-001")

    payload = baseline[0].model_dump(mode="python")
    payload["control_evidence"]["privileged_mfa"] = ControlEvidence(
        state="ABSENT", evidence_refs=["synthetic-evidence:positive"], evidence_note="Tested explicit absence."
    ).model_dump()
    assert evaluate_rule(FacilityManifest.model_validate(payload), mfa_rule).classification == "APPLICABLE"

    payload["control_evidence"]["privileged_mfa"] = ControlEvidence(
        state="PRESENT", evidence_refs=["synthetic-evidence:negative"], evidence_note="Tested explicit presence."
    ).model_dump()
    assert evaluate_rule(FacilityManifest.model_validate(payload), mfa_rule).classification == "NOT_APPLICABLE"

    payload["control_evidence"].pop("privileged_mfa")
    missing = evaluate_rule(FacilityManifest.model_validate(payload), mfa_rule)
    assert missing.classification == "UNKNOWN"
    assert missing.missing_information

    contradictory = baseline[0].model_copy(deep=True)
    contradictory.control_evidence["privileged_mfa"] = ControlEvidence(
        state="UNKNOWN", conflicting_observations=["PRESENT", "ABSENT"],
        evidence_refs=["synthetic-evidence:contradictory"], evidence_note="Conflicting source observations."
    )
    contradictory_result = evaluate_rule(contradictory, mfa_rule)
    assert contradictory_result.classification == "UNKNOWN"
    assert contradictory_result.missing_information


def test_results_include_evidence_assets_controls_and_explanation():
    facility = next(f for f in generate_facilities(10, 2) if f.generation.scenario_class == "single_weakness")
    result = evaluate_facility(facility, RULES)
    assert len(result.results) == 6
    for item in result.results:
        assert item.rule_id and item.classification in {"APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"}
        assert item.affected_assets
        assert item.evidence_references
        assert item.relevant_security_control_ids
        assert item.explanation


def test_invalid_asset_references_are_rejected():
    manifest = generate_facilities(1, 4)[0]
    changed_role = manifest.privileged_roles[0].model_copy(update={"privilege_scope_asset_refs": ["asset-does-not-exist"]})
    malformed = manifest.model_copy(update={"privileged_roles": [changed_role, *manifest.privileged_roles[1:]]})
    rule = next(rule for rule in RULES.rules if rule.rule_id == "AIDCSB-IAM-001")
    with pytest.raises(ValidationError):
        evaluate_rule(malformed, rule)
