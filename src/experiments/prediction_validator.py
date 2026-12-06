"""Post-generation semantic checks for model outputs; never changes predictions."""
from __future__ import annotations

from src.experiments.example_selector import LABEL_MAP


def _predicate_state(facility, predicate):
    fact = facility.facts.get(predicate.fact)
    if fact is None or fact.status == "UNKNOWN" or not isinstance(fact.value, bool):
        return None
    return fact.value is predicate.equals


def _rule_classification(facility, threat):
    predicates = [*threat.preconditions, threat.unsafe_when]
    states = [_predicate_state(facility, predicate) for predicate in predicates]
    if any(state is False for state in states):
        return "NOT_APPLICABLE"
    if any(state is None for state in states):
        return "UNKNOWN"
    return "APPLICABLE"


def validate_prediction_semantics(facility, threats, response):
    """Return review flags for identifier, evidence, and predicate consistency.

    The result is diagnostic only. It does not rewrite or reject the LLM output.
    """
    by_threat_id = {threat.threat_id: threat for threat in threats}
    by_scenario_id = {threat.id: threat for threat in threats}
    expected_ids = set(by_threat_id)
    canonical_evidence = {
        f"fact:{facility.id}:{fact_key}" for fact_key in facility.facts
    }
    seen = set()
    issues = []
    predicted_ids = []

    for index, finding in enumerate(response.findings):
        threat_id = finding.threat_id
        predicted_ids.append(threat_id)
        threat = by_threat_id.get(threat_id)
        if threat is None and threat_id in by_scenario_id:
            threat = by_scenario_id[threat_id]
            issues.append({
                "code": "SCENARIO_ID_USED_AS_THREAT_ID",
                "finding_index": index,
                "value": threat_id,
                "expected_threat_id": threat.threat_id,
            })
        elif threat is None:
            issues.append({
                "code": "UNKNOWN_THREAT_ID",
                "finding_index": index,
                "value": threat_id,
            })
            continue

        if threat.threat_id in seen:
            issues.append({
                "code": "DUPLICATE_THREAT_FINDING",
                "finding_index": index,
                "value": threat.threat_id,
            })
        seen.add(threat.threat_id)

        invalid_refs = sorted(set(finding.evidence_refs) - canonical_evidence)
        if invalid_refs:
            issues.append({
                "code": "INVALID_EVIDENCE_REFERENCE",
                "finding_index": index,
                "threat_id": threat.threat_id,
                "values": invalid_refs,
            })

        required_fact_refs = {
            f"fact:{facility.id}:{predicate.fact}"
            for predicate in [*threat.preconditions, threat.unsafe_when]
            if predicate.fact in facility.facts
        }
        missing_refs = sorted(required_fact_refs - set(finding.evidence_refs))
        if missing_refs:
            issues.append({
                "code": "MISSING_PREDICATE_EVIDENCE",
                "finding_index": index,
                "threat_id": threat.threat_id,
                "values": missing_refs,
            })

        expected = _rule_classification(facility, threat)
        if finding.classification != expected:
            issues.append({
                "code": "PREDICATE_CLASSIFICATION_MISMATCH",
                "finding_index": index,
                "threat_id": threat.threat_id,
                "predicted": finding.classification,
                "predicate_result": expected,
            })
            if finding.confidence is not None and finding.confidence >= 0.8:
                issues.append({
                    "code": "HIGH_CONFIDENCE_ON_PREDICATE_MISMATCH",
                    "finding_index": index,
                    "threat_id": threat.threat_id,
                    "confidence": finding.confidence,
                })

    missing_ids = sorted(expected_ids - seen)
    for threat_id in missing_ids:
        issues.append({"code": "MISSING_THREAT_FINDING", "threat_id": threat_id})

    return {
        "status": "review_required" if issues else "consistent_with_supplied_predicates",
        "issue_count": len(issues),
        "issues": issues,
        "expected_threat_count": len(expected_ids),
        "predicted_finding_count": len(response.findings),
        "unique_predicted_threat_count": len(seen),
    }


def compare_authored_labels(threats, labels, response):
    """Compare predictions to seed labels without treating them as adjudicated."""
    threat_by_scenario = {threat.id: threat for threat in threats}
    expected_by_threat = {label.threat_id: label for label in labels}
    predicted_by_threat = {}
    for finding in response.findings:
        threat_id = finding.threat_id
        if threat_id in threat_by_scenario:
            threat_id = threat_by_scenario[threat_id].threat_id
        predicted_by_threat.setdefault(threat_id, finding.classification)

    comparable = 0
    agreement = 0
    for threat_id, label in expected_by_threat.items():
        predicted = predicted_by_threat.get(threat_id)
        if predicted is not None:
            comparable += 1
            agreement += predicted == LABEL_MAP[label.label]

    denominator = len(expected_by_threat)
    return {
        "basis": "authored_seed_labels_requires_expert_review",
        "matching_policy": "scenario_id_crosswalk_used_for_comparison_only",
        "agreement_count": agreement,
        "comparable_count": comparable,
        "label_count": denominator,
        "agreement_rate": agreement / denominator if denominator else None,
    }
