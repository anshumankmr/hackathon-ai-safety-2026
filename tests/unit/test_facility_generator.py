import json
import re

import pytest
from pydantic import ValidationError

from src.generator.generate_facilities import (
    dataset_statistics,
    generate_facilities,
    render_jsonl,
)
from src.generator.models import FacilityManifest


def test_seed_reproduces_identical_jsonl():
    first = render_jsonl(generate_facilities(count=30, seed=42))
    second = render_jsonl(generate_facilities(count=30, seed=42))
    assert first == second
    assert len(first.splitlines()) == 30


def test_default_seed_set_covers_all_scenario_dimensions_and_states():
    facilities = generate_facilities(count=30, seed=42)
    stats = dataset_statistics(facilities)
    assert stats["scenario_class_counts"] == {
        "contradictory": 6,
        "incomplete": 6,
        "interacting_weaknesses": 6,
        "secure": 6,
        "single_weakness": 6,
    }
    assert stats["positive_secure_records"] == 6
    assert stats["negative_weakness_records"] == 12
    assert stats["unknown_control_records"] == 12
    assert stats["contradictory_control_records"] == 6


def test_relationships_validate_and_synthetic_ids_are_unique():
    facilities = generate_facilities(count=80, seed=7)
    ids = [facility.facility_id for facility in facilities]
    assert len(ids) == len(set(ids))
    for facility in facilities:
        validated = FacilityManifest.model_validate_json(facility.model_dump_json())
        assert all(identity.synthetic for identity in validated.identities)
        assert all(asset.trust_boundary_ref in {b.id for b in validated.trust_boundaries}
                   for asset in validated.assets)
        assert all(net.external_route in {"none", "synthetic_gateway"} for net in validated.networks)
        serialized = json.dumps(validated.model_dump()).lower()
        assert "password" not in serialized and "client_secret" not in serialized
        assert "https://" not in serialized
        assert re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", serialized) is None


def test_generator_rejects_non_positive_counts():
    with pytest.raises(ValueError, match="at least 1"):
        generate_facilities(count=0, seed=42)


def test_manifest_rejects_dangling_component_relationships():
    payload = generate_facilities(count=1, seed=42)[0].model_dump(mode="json")
    payload["compute_nodes"][0]["gpu_cluster_ref"] = "missing-cluster"
    with pytest.raises(ValidationError, match="compute nodes disagree"):
        FacilityManifest.model_validate(payload)
