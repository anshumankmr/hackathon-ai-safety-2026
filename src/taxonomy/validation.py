"""Load and validate taxonomy references against the imported knowledge base."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from src.taxonomy.models import MappingDocument, SecurityControlCatalog, ThreatTaxonomy


class TaxonomyValidationError(ValueError):
    """Raised when taxonomy records are malformed or cite absent source records."""


def load_yaml(path: Path) -> dict[str, Any]:
    value = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise TaxonomyValidationError(f"Expected a YAML mapping in {path}")
    return value


def knowledge_records(root: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for path in sorted(root.glob("*/records.jsonl")):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise TaxonomyValidationError(f"Invalid JSONL at {path}:{line_number}: {exc}") from exc
            if not isinstance(row, dict):
                raise TaxonomyValidationError(f"Expected an object at {path}:{line_number}")
            records.append(row)
    return records


def _resolve(reference: Any, records: list[dict[str, Any]], where: str) -> None:
    candidates = [row for row in records if row.get("source_id") == reference.source_id]
    if reference.reference_id is not None:
        candidates = [row for row in candidates if row.get("reference_id") == reference.reference_id]
    else:
        candidates = [row for row in candidates if row.get("reference_id") is None]
    if reference.section_id is not None:
        candidates = [row for row in candidates if row.get("section_id") == reference.section_id]
    if reference.title:
        candidates = [row for row in candidates if row.get("title") == reference.title]
    if reference.source_version is not None:
        candidates = [row for row in candidates if row.get("source_version") == reference.source_version]
    if not candidates:
        raise TaxonomyValidationError(
            f"Unresolved source reference at {where}: {reference.source_id}/"
            f"{reference.reference_id or reference.section_id}/{reference.title}"
        )


def _unique(values: list[str], label: str) -> None:
    if len(values) != len(set(values)):
        duplicates = sorted({value for value in values if values.count(value) > 1})
        raise TaxonomyValidationError(f"Duplicate {label}: {', '.join(duplicates)}")


def validate_taxonomy_documents(
    threat_data: dict[str, Any],
    control_data: dict[str, Any],
    mapping_data: dict[str, Any],
    records: list[dict[str, Any]],
) -> dict[str, int]:
    """Validate IDs, typed content, references and provenance without network access."""
    try:
        taxonomy = ThreatTaxonomy.model_validate(threat_data)
        controls = SecurityControlCatalog.model_validate(control_data)
        mappings = MappingDocument.model_validate(mapping_data)
    except ValidationError as exc:
        raise TaxonomyValidationError(str(exc)) from exc

    category_ids = [item.category_id for item in taxonomy.categories]
    _unique(category_ids, "category IDs")
    _unique([item.internal_id for item in taxonomy.entries], "internal threat IDs")
    _unique([f"{item.source_id}:{item.reference_id}" for item in controls.entries], "control references")
    _unique([item.internal_id for item in mappings.entries], "mapping threat IDs")

    category_set = set(category_ids)
    threat_ids = {item.internal_id for item in taxonomy.entries}
    control_keys = {f"{item.source_id}:{item.reference_id}" for item in controls.entries}
    mapping_ids = {item.internal_id for item in mappings.entries}
    missing = sorted(threat_ids - mapping_ids)
    extra = sorted(mapping_ids - threat_ids)
    if missing or extra:
        raise TaxonomyValidationError(f"Mapping entries mismatch threats; missing={missing}, unknown={extra}")

    for item in taxonomy.entries:
        if item.category not in category_set:
            raise TaxonomyValidationError(f"Unknown category {item.category!r} on {item.internal_id}")
        for ref in item.provenance:
            _resolve(ref, records, f"threat {item.internal_id} provenance")

    for control in controls.entries:
        _resolve(control.provenance[0], records, f"control {control.source_id}:{control.reference_id}")
        if (control.provenance[0].source_id != control.source_id
                or control.provenance[0].reference_id != control.reference_id):
            raise TaxonomyValidationError(
                f"Control provenance must cite its own source record: {control.source_id}:{control.reference_id}"
            )

    for mapping in mappings.entries:
        seen_targets: set[str] = set()
        for index, relation in enumerate(mapping.external_references):
            if relation.target:
                _resolve(relation.target, records, f"mapping {mapping.internal_id} external[{index}]")
                key = (f"{relation.target.source_id}:{relation.target.reference_id}:"
                       f"{relation.target.section_id}:{relation.target.title}")
                if key in seen_targets:
                    raise TaxonomyValidationError(f"Duplicate external target in {mapping.internal_id}: {key}")
                seen_targets.add(key)
            for basis in relation.source_basis:
                _resolve(basis, records, f"mapping {mapping.internal_id} external[{index}] source_basis")

        seen_controls: set[str] = set()
        for index, relation in enumerate(mapping.control_mappings):
            target_key = f"{relation.target.source_id}:{relation.target.reference_id}"
            if target_key not in control_keys:
                raise TaxonomyValidationError(f"Unknown control target in {mapping.internal_id}: {target_key}")
            if target_key in seen_controls:
                raise TaxonomyValidationError(f"Duplicate control target in {mapping.internal_id}: {target_key}")
            seen_controls.add(target_key)
            _resolve(relation.target, records, f"mapping {mapping.internal_id} control[{index}] target")
            for basis in relation.source_basis:
                _resolve(basis, records, f"mapping {mapping.internal_id} control[{index}] source_basis")

    return {
        "categories": len(taxonomy.categories),
        "threat_vectors": len(taxonomy.entries),
        "security_controls": len(controls.entries),
        "threat_mappings": len(mappings.entries),
    }


def validate_taxonomy_files(
    taxonomy_dir: Path = Path("taxonomy"), knowledge_base_dir: Path = Path("knowledge_base")
) -> dict[str, int]:
    return validate_taxonomy_documents(
        load_yaml(taxonomy_dir / "threat_vectors.yaml"),
        load_yaml(taxonomy_dir / "security_controls.yaml"),
        load_yaml(taxonomy_dir / "mappings.yaml"),
        knowledge_records(knowledge_base_dir),
    )
