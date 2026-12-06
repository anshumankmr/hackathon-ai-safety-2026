from __future__ import annotations

from copy import deepcopy
from pathlib import Path

import pytest

from src.taxonomy.models import ThreatReferenceMapping
from src.taxonomy.validation import (
    TaxonomyValidationError,
    knowledge_records,
    load_yaml,
    validate_taxonomy_documents,
    validate_taxonomy_files,
)


ROOT = Path(__file__).resolve().parents[2]
TAXONOMY_DIR = ROOT / "taxonomy"
KB_DIR = ROOT / "knowledge_base"


def documents():
    return (
        load_yaml(TAXONOMY_DIR / "threat_vectors.yaml"),
        load_yaml(TAXONOMY_DIR / "security_controls.yaml"),
        load_yaml(TAXONOMY_DIR / "mappings.yaml"),
        knowledge_records(KB_DIR),
    )


def test_checked_in_taxonomy_resolves_to_imported_source_records():
    counts = validate_taxonomy_files(TAXONOMY_DIR, KB_DIR)
    assert counts == {
        "categories": 9,
        "threat_vectors": 9,
        "security_controls": 40,
        "threat_mappings": 9,
    }


def test_duplicate_internal_threat_ids_are_rejected():
    threats, controls, mappings, records = documents()
    threats["entries"].append(deepcopy(threats["entries"][0]))
    with pytest.raises(TaxonomyValidationError, match="Duplicate internal threat IDs"):
        validate_taxonomy_documents(threats, controls, mappings, records)


def test_duplicate_source_control_ids_are_rejected():
    threats, controls, mappings, records = documents()
    controls["entries"].append(deepcopy(controls["entries"][0]))
    with pytest.raises(TaxonomyValidationError, match="Duplicate control references"):
        validate_taxonomy_documents(threats, controls, mappings, records)


def test_unknown_external_reference_is_rejected():
    threats, controls, mappings, records = documents()
    mappings["entries"][0]["external_references"][0]["target"]["reference_id"] = "T0000"
    with pytest.raises(TaxonomyValidationError, match="Unresolved source reference"):
        validate_taxonomy_documents(threats, controls, mappings, records)


def test_missing_mapping_provenance_is_rejected():
    threats, controls, mappings, records = documents()
    del mappings["entries"][0]["external_references"][0]["source_basis"]
    with pytest.raises(TaxonomyValidationError, match="source_basis"):
        validate_taxonomy_documents(threats, controls, mappings, records)


def test_unmapped_confidence_is_explicit_and_has_no_target():
    mapping = ThreatReferenceMapping.model_validate({
        "target": None,
        "confidence": "UNMAPPED",
        "rationale": "No source record describes this internal scenario at the required specificity.",
        "source_basis": [{
            "source_id": "nist_sp800_53",
            "reference_id": "ra-3",
            "section_id": "ra",
            "title": "Risk Assessment",
            "source_version": "5.2.0",
        }],
    })
    assert mapping.confidence == "UNMAPPED"
    assert mapping.target is None
