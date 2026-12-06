"""Deterministic typed applicability rules for synthetic FacilityManifest data."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

import yaml
from pydantic import Field

from src.data.models import SentinelModel
from src.generator.models import ControlEvidence, FacilityManifest


Classification = Literal["APPLICABLE", "NOT_APPLICABLE", "UNKNOWN"]
State = Literal["PRESENT", "ABSENT", "UNKNOWN"]
EvidenceKey = Literal[
    "privileged_mfa", "vendor_approval", "vendor_time_bound_access", "network_segmentation",
    "backup_isolation", "supplier_integrity_verification", "pipeline_artifact_provenance",
]
AssetSelector = Literal[
    "privileged_role_assets", "vendor_access_assets", "research_network_assets",
    "backup_storage_assets", "supplier_assets", "pipeline_assets",
]

CONTROL_TOPOLOGY = {
    "privileged_mfa": "privileged_roles", "vendor_approval": "vendor_access",
    "vendor_time_bound_access": "vendor_access", "network_segmentation": "networks",
    "backup_isolation": "backup_storage", "supplier_integrity_verification": "hardware_suppliers",
    "pipeline_artifact_provenance": "software_deployment_pipelines",
}


class RuleCondition(SentinelModel):
    evidence_keys: list[EvidenceKey] = Field(min_length=1)
    operator: Literal["any_equals"]
    value: State


class SourceReference(SentinelModel):
    source_id: str
    reference_id: str
    section_id: str
    source_version: str
    title: str


class ApplicabilityRule(SentinelModel):
    rule_id: str
    title: str
    category: Literal["IDENTITY", "NETWORK", "STORAGE", "SUPPLY_CHAIN", "SOFTWARE"]
    description: str
    condition: RuleCondition
    affected_asset_selector: AssetSelector
    rationale: str = Field(min_length=1)
    source_refs: list[SourceReference] = Field(min_length=1)
    control_ids: list[str] = Field(min_length=1)


class RuleSet(SentinelModel):
    schema_version: Literal["1.0.0"]
    rules: list[ApplicabilityRule] = Field(min_length=1)


class RuleEvaluation(SentinelModel):
    rule_id: str
    classification: Classification
    affected_assets: list[str]
    evidence_references: list[str]
    missing_information: list[str]
    relevant_security_control_ids: list[str]
    explanation: str


class FacilityEvaluation(SentinelModel):
    facility_id: str
    results: list[RuleEvaluation]


def _verify_catalog_references(rule_set: RuleSet, catalog_path: Path) -> None:
    catalog = yaml.safe_load(catalog_path.read_text(encoding="utf-8"))
    known = {(entry["source_id"], entry["reference_id"].lower()) for entry in catalog["entries"]}
    aliases = {"NIST": "nist_sp800_53", "SL5": "sl5"}
    for rule in rule_set.rules:
        for source in rule.source_refs:
            if (source.source_id, source.reference_id.lower()) not in known:
                raise ValueError(f"Unverified source reference {source.source_id}:{source.reference_id} in {rule.rule_id}")
        for control_id in rule.control_ids:
            prefix, separator, reference_id = control_id.partition(":")
            if not separator or prefix not in aliases or (aliases[prefix], reference_id.lower()) not in known:
                raise ValueError(f"Unverified security control ID {control_id} in {rule.rule_id}")


def load_rules(path: Path, catalog_path: Path | None = None) -> RuleSet:
    rule_set = RuleSet.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    ids = [rule.rule_id for rule in rule_set.rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Applicability rule IDs must be unique")
    if catalog_path is not None:
        _verify_catalog_references(rule_set, catalog_path)
    return rule_set


def _assets_for(manifest: FacilityManifest, selector: AssetSelector) -> list[str]:
    if selector == "privileged_role_assets":
        return sorted({asset for role in manifest.privileged_roles for asset in role.privilege_scope_asset_refs})
    if selector == "vendor_access_assets":
        return sorted({asset for access in manifest.vendor_access for asset in access.asset_refs})
    if selector == "research_network_assets":
        return sorted({network.asset_ref for network in manifest.networks if network.plane == "research"})
    if selector == "backup_storage_assets":
        return sorted({storage.asset_ref for storage in manifest.backup_storage})
    if selector == "supplier_assets":
        return sorted({asset for supplier in manifest.hardware_suppliers for asset in supplier.supplies_asset_refs})
    if selector == "pipeline_assets":
        return sorted({asset for pipeline in manifest.software_deployment_pipelines
                       for asset in [pipeline.asset_ref, *pipeline.deploys_to_asset_refs]})
    raise ValueError(f"Unsupported typed asset selector: {selector}")


def evaluate_rule(manifest: FacilityManifest, rule: ApplicabilityRule) -> RuleEvaluation:
    # Revalidate incoming typed records because Pydantic model_copy(update=...) can bypass validation.
    manifest = FacilityManifest.model_validate(manifest.model_dump(mode="python"))
    affected = _assets_for(manifest, rule.affected_asset_selector)
    asset_ids = {asset.id for asset in manifest.assets}
    if not set(affected) <= asset_ids:
        raise ValueError(f"Rule {rule.rule_id} resolved an invalid asset reference")
    if not affected:
        return RuleEvaluation(rule_id=rule.rule_id, classification="NOT_APPLICABLE", affected_assets=[],
            evidence_references=[], missing_information=[], relevant_security_control_ids=rule.control_ids,
            explanation="The facility has no assets in this rule's evaluation scope.")

    observations: list[tuple[str, ControlEvidence | None]] = [
        (key, manifest.control_evidence.get(key)) for key in rule.condition.evidence_keys
    ]
    evidence_refs = sorted({ref for _, evidence in observations if evidence for ref in evidence.evidence_refs})
    triggered = [key for key, evidence in observations if evidence and evidence.state == rule.condition.value
                 and not evidence.conflicting_observations]
    unknown = [(key, evidence) for key, evidence in observations
               if evidence is None or evidence.state == "UNKNOWN" or evidence.conflicting_observations]
    if triggered:
        classification: Classification = "APPLICABLE"
        missing = []
        explanation = f"Explicit {rule.condition.value} evidence satisfies the rule condition for {', '.join(triggered)}."
    elif unknown:
        classification = "UNKNOWN"
        missing = []
        for key, evidence in unknown:
            if evidence is None:
                missing.append(f"No evidence record exists for '{key}'.")
            elif evidence.conflicting_observations:
                missing.append(f"'{key}' has conflicting observations: {', '.join(evidence.conflicting_observations)}.")
            else:
                missing.append(f"Evidence for '{key}' is UNKNOWN.")
        explanation = "The rule cannot be resolved because required evidence is missing, unknown, or contradictory."
    else:
        classification = "NOT_APPLICABLE"
        missing = []
        explanation = "All required evidence explicitly shows the triggering condition is absent."
    return RuleEvaluation(rule_id=rule.rule_id, classification=classification, affected_assets=affected,
        evidence_references=evidence_refs, missing_information=missing,
        relevant_security_control_ids=rule.control_ids,
        explanation=f"{explanation} {rule.rationale}")


def evaluate_facility(manifest: FacilityManifest, rule_set: RuleSet) -> FacilityEvaluation:
    valid = FacilityManifest.model_validate(manifest.model_dump(mode="python"))
    results = [evaluate_rule(valid, rule) for rule in rule_set.rules]
    return FacilityEvaluation(facility_id=valid.facility_id, results=results)


def evaluate_jsonl(input_path: Path, rules_path: Path, output_path: Path,
                   catalog_path: Path) -> dict[str, int | str]:
    rule_set = load_rules(rules_path, catalog_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    counts = {"APPLICABLE": 0, "NOT_APPLICABLE": 0, "UNKNOWN": 0}
    total = 0
    with input_path.open(encoding="utf-8") as source, output_path.open("w", encoding="utf-8", newline="\n") as target:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue
            try:
                manifest = FacilityManifest.model_validate_json(line)
            except Exception as exc:
                raise ValueError(f"Invalid FacilityManifest on line {line_number}: {exc}") from exc
            result = evaluate_facility(manifest, rule_set)
            target.write(result.model_dump_json() + "\n")
            total += len(result.results)
            for item in result.results:
                counts[item.classification] += 1
    return {"facilities": total // len(rule_set.rules), "evaluations": total, **counts, "output": str(output_path)}
