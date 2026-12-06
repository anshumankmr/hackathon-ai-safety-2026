"""Deterministic synthetic facility generator for AIDCSB defensive research."""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import random
from collections import Counter
from pathlib import Path
from typing import Iterable

from src.generator.models import (
    ControlEvidence,
    ComputeNode,
    FacilityAsset,
    FacilityIdentity,
    FacilityManifest,
    FacilityNetwork,
    GenerationMetadata,
    GPUCluster,
    HardwareSupplier,
    MonitoringSystem,
    PhysicalZone,
    PrivilegedRole,
    SoftwarePipeline,
    StorageSystem,
    TrustBoundary,
    VendorAccess,
)

LOG = logging.getLogger("aidcsb.generator")
CONTROL_NAMES = (
    "privileged_mfa",
    "vendor_approval",
    "vendor_time_bound_access",
    "network_segmentation",
    "model_storage_immutability",
    "backup_isolation",
    "pipeline_artifact_provenance",
    "supplier_integrity_verification",
    "monitoring_alerting",
)
SCENARIO_CLASSES = (
    "secure",
    "single_weakness",
    "interacting_weaknesses",
    "incomplete",
    "contradictory",
)
INTERACTION_BUNDLES = (
    ("vendor_approval", "vendor_time_bound_access"),
    ("network_segmentation", "model_storage_immutability"),
    ("backup_isolation", "monitoring_alerting"),
    ("pipeline_artifact_provenance", "supplier_integrity_verification"),
)


def _optional_bool(state: str) -> bool | None:
    if state == "PRESENT":
        return True
    if state == "ABSENT":
        return False
    return None


def _scenario_plan(scenario_class: str, rng: random.Random) -> tuple[str, str, dict[str, object]]:
    parameters: dict[str, object] = {name: "PRESENT" for name in CONTROL_NAMES}
    if scenario_class == "secure":
        template_id = "AIDCSB-SECURE-BASELINE"
        parameters["weak_controls"] = []
        parameters["unknown_controls"] = []
        parameters["contradictory_controls"] = []
    elif scenario_class == "single_weakness":
        control = rng.choice(CONTROL_NAMES)
        parameters[control] = "ABSENT"
        template_id = "AIDCSB-SINGLE-CONTROL-WEAKNESS"
        parameters["weak_controls"] = [control]
        parameters["unknown_controls"] = []
        parameters["contradictory_controls"] = []
    elif scenario_class == "interacting_weaknesses":
        controls = list(rng.choice(INTERACTION_BUNDLES))
        if rng.random() < 0.35:
            remaining = [control for control in CONTROL_NAMES if control not in controls]
            controls.append(rng.choice(remaining))
        for control in controls:
            parameters[control] = "ABSENT"
        template_id = "AIDCSB-INTERACTING-CONTROL-WEAKNESSES"
        parameters["weak_controls"] = controls
        parameters["unknown_controls"] = []
        parameters["contradictory_controls"] = []
    elif scenario_class == "incomplete":
        controls = rng.sample(CONTROL_NAMES, k=rng.randint(2, 4))
        for control in controls:
            parameters[control] = "UNKNOWN"
        template_id = "AIDCSB-INCOMPLETE-EVIDENCE"
        parameters["weak_controls"] = []
        parameters["unknown_controls"] = controls
        parameters["contradictory_controls"] = []
    else:
        controls = rng.sample(CONTROL_NAMES, k=rng.randint(1, 3))
        for control in controls:
            parameters[control] = "CONTRADICTORY"
        template_id = "AIDCSB-CONTRADICTORY-EVIDENCE"
        parameters["weak_controls"] = []
        parameters["unknown_controls"] = []
        parameters["contradictory_controls"] = controls
    return scenario_class, template_id, parameters


def _make_facility(index: int, count: int, seed: int, rng: random.Random, scenario_class: str) -> FacilityManifest:
    scenario_class, template_id, plan = _scenario_plan(scenario_class, rng)
    facility_id = f"AIDCSB-FAC-{index + 1:05d}"
    # All names and links are local synthetic labels. No IP address or credential is generated.
    zones = [
        PhysicalZone(id="zone-perimeter", zone_type="perimeter", access_tier="public"),
        PhysicalZone(id="zone-operations", zone_type="operations", access_tier="staff"),
        PhysicalZone(id="zone-compute", zone_type="compute_hall", access_tier="restricted"),
        PhysicalZone(id="zone-storage", zone_type="restricted_storage", access_tier="critical"),
        PhysicalZone(id="zone-loading", zone_type="loading", access_tier="staff"),
    ]
    boundaries = [
        TrustBoundary(id="boundary-research", zone_refs=["zone-compute", "zone-operations"]),
        TrustBoundary(id="boundary-management", zone_refs=["zone-operations", "zone-compute"]),
        TrustBoundary(id="boundary-storage", zone_refs=["zone-storage"]),
        TrustBoundary(id="boundary-vendor", zone_refs=["zone-loading"]),
    ]
    networks = [
        FacilityNetwork(id="network-research", asset_ref="asset-network-research", plane="research", trust_boundary_ref="boundary-research", segmentation_state="UNKNOWN" if plan["network_segmentation"] == "CONTRADICTORY" else plan["network_segmentation"]),
        FacilityNetwork(id="network-management", asset_ref="asset-network-management", plane="management", trust_boundary_ref="boundary-management"),
        FacilityNetwork(id="network-storage", asset_ref="asset-network-storage", plane="storage", trust_boundary_ref="boundary-storage"),
        FacilityNetwork(id="network-monitoring", asset_ref="asset-network-monitoring", plane="monitoring", trust_boundary_ref="boundary-management"),
    ]
    identities = [
        FacilityIdentity(id="identity-researcher", identity_type="human", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-security-admin", identity_type="human", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-training-service", identity_type="service", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-inference-service", identity_type="service", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-backup-service", identity_type="service", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-deploy-service", identity_type="service", authentication_state="PRESENT"),
        FacilityIdentity(id="identity-vendor-engineer", identity_type="vendor", authentication_state="PRESENT"),
    ]

    cluster_count = rng.choice((1, 2))
    nodes_per_cluster = rng.choice((2, 4))
    clusters: list[GPUCluster] = []
    nodes: list[ComputeNode] = []
    assets: list[FacilityAsset] = []

    def add_asset(asset_id: str, kind: str, zone: str, boundary: str, classification: str = "restricted"):
        assets.append(FacilityAsset(id=asset_id, kind=kind, zone_ref=zone,
                                    trust_boundary_ref=boundary, classification=classification))

    add_asset("asset-network-research", "network", "zone-compute", "boundary-research", "internal")
    add_asset("asset-network-management", "network", "zone-operations", "boundary-management", "internal")
    add_asset("asset-network-storage", "network", "zone-storage", "boundary-storage", "restricted")
    add_asset("asset-network-monitoring", "network", "zone-operations", "boundary-management", "internal")
    for cluster_index in range(cluster_count):
        cluster_id = f"gpu-cluster-{cluster_index + 1}"
        cluster_asset = f"asset-{cluster_id}"
        node_ids = [f"compute-node-{cluster_index + 1}-{node_index + 1}" for node_index in range(nodes_per_cluster)]
        clusters.append(GPUCluster(id=cluster_id, asset_ref=cluster_asset,
                                   compute_node_refs=node_ids, zone_ref="zone-compute",
                                   network_refs=["network-research", "network-management"]))
        add_asset(cluster_asset, "gpu_cluster", "zone-compute", "boundary-research")
        for node_id in node_ids:
            node_asset = f"asset-{node_id}"
            nodes.append(ComputeNode(id=node_id, asset_ref=node_asset, gpu_cluster_ref=cluster_id,
                                     zone_ref="zone-compute", network_refs=["network-research", "network-management"],
                                     service_identity_ref="identity-training-service"))
            add_asset(node_asset, "compute_node", "zone-compute", "boundary-research")

    model_immutability = plan["model_storage_immutability"]
    backup_isolation = plan["backup_isolation"]
    storage_definitions = [
        ("model-weight-store", "asset-model-weight-store", "model_weight_storage", "identity-inference-service", "identity-training-service", model_immutability, True),
        ("dataset-store", "asset-dataset-store", "dataset_storage", "identity-training-service", "identity-training-service", "PRESENT", True),
        ("backup-store", "asset-backup-store", "backup_storage", "identity-backup-service", "identity-backup-service", "PRESENT", backup_isolation),
    ]
    storage_groups: dict[str, list[StorageSystem]] = {"model_weight_storage": [], "dataset_storage": [], "backup_storage": []}
    for storage_id, asset_id, group, reader, writer, version_state, isolation_state in storage_definitions:
        add_asset(asset_id, group, "zone-storage", "boundary-storage", "synthetic_sensitive")
        storage_groups[group].append(StorageSystem(
            id=storage_id, asset_ref=asset_id, network_ref="network-storage",
            reader_identity_refs=[reader], writer_identity_refs=[writer],
            versioning_enabled=_optional_bool(version_state),
            isolated_from_research_network=_optional_bool(isolation_state),
        ))
    for net in networks:
        if net.id == "network-research" and plan["network_segmentation"] == "ABSENT":
            net.external_route = "synthetic_gateway"

    add_asset("asset-deployment-pipeline", "pipeline", "zone-operations", "boundary-management", "internal")
    add_asset("asset-monitoring", "monitoring", "zone-operations", "boundary-management", "internal")
    nodes_to_cover = [node.asset_ref for node in nodes]
    pipeline_state = "UNKNOWN" if plan["pipeline_artifact_provenance"] == "CONTRADICTORY" else plan["pipeline_artifact_provenance"]
    supplier_state = "UNKNOWN" if plan["supplier_integrity_verification"] == "CONTRADICTORY" else plan["supplier_integrity_verification"]
    monitoring_state = "UNKNOWN" if plan["monitoring_alerting"] == "CONTRADICTORY" else plan["monitoring_alerting"]
    mfa_state = "UNKNOWN" if plan["privileged_mfa"] == "CONTRADICTORY" else plan["privileged_mfa"]
    pipeline = SoftwarePipeline(
        id="pipeline-model-deploy", asset_ref="asset-deployment-pipeline", network_ref="network-management",
        identity_ref="identity-deploy-service", deploys_to_asset_refs=["asset-model-weight-store", *nodes_to_cover],
        artifact_provenance_state=pipeline_state,
    )
    monitoring = MonitoringSystem(
        id="monitoring-core", asset_ref="asset-monitoring", network_ref="network-monitoring",
        watches_asset_refs=[asset.id for asset in assets if asset.kind != "network"],
        alerting_state=monitoring_state,
    )
    supplier_assets = [cluster.asset_ref for cluster in clusters] + [node.asset_ref for node in nodes]
    supplier = HardwareSupplier(id="supplier-synthetic-01", supplies_asset_refs=supplier_assets,
                                integrity_verification_state=supplier_state)
    roles = [
        PrivilegedRole(id="role-facility-admin", identity_refs=["identity-security-admin"],
                       privilege_scope_asset_refs=[a.id for a in assets], mfa_state=mfa_state),
        PrivilegedRole(id="role-vendor-maintenance", identity_refs=["identity-vendor-engineer"],
                       privilege_scope_asset_refs=[nodes[0].asset_ref], mfa_state=mfa_state),
    ]
    vendor_approval = plan["vendor_approval"]
    vendor_time_bound = plan["vendor_time_bound_access"]
    access = VendorAccess(
        vendor_ref=supplier.id, identity_ref="identity-vendor-engineer",
        asset_refs=[nodes[0].asset_ref],
        time_bounded=True if vendor_time_bound == "PRESENT" else False if vendor_time_bound == "ABSENT" else None,
        approval_state=vendor_approval if vendor_approval != "CONTRADICTORY" else "UNKNOWN",
    )
    evidence: dict[str, ControlEvidence] = {}
    contradictory = set(plan["contradictory_controls"])
    unknown = set(plan["unknown_controls"])
    for control in CONTROL_NAMES:
        value = plan[control]
        if control in contradictory:
            evidence[control] = ControlEvidence(state="UNKNOWN", conflicting_observations=["PRESENT", "ABSENT"],
                evidence_refs=[f"synthetic-evidence:{facility_id}:controls:{control}:observation-1", f"synthetic-evidence:{facility_id}:controls:{control}:observation-2"],
                evidence_note="Synthetic sources intentionally disagree; neither observation is treated as truth.")
        elif control in unknown:
            evidence[control] = ControlEvidence(state="UNKNOWN", evidence_refs=[f"synthetic-evidence:{facility_id}:controls:{control}:missing"], evidence_note="Synthetic scenario omits sufficient evidence.")
        else:
            evidence[control] = ControlEvidence(state=value,
                evidence_refs=[f"synthetic-evidence:{facility_id}:controls:{control}"],
                evidence_note="Synthetic configuration claim; not an observed real facility control.")

    metadata_parameters: dict[str, str | int | bool | list[str] | dict[str, str]] = {
        "cluster_count": cluster_count,
        "nodes_per_cluster": nodes_per_cluster,
        "weak_controls": list(plan["weak_controls"]),
        "unknown_controls": list(plan["unknown_controls"]),
        "contradictory_controls": list(plan["contradictory_controls"]),
        "control_states": {name: str(plan[name]) for name in CONTROL_NAMES},
        "synthetic_only": True,
        "network_addressing": "logical_names_only",
    }
    return FacilityManifest(
        facility_id=facility_id,
        name=f"Synthetic AI data-centre scenario {index + 1:05d}",
        generation=GenerationMetadata(seed=seed, requested_count=count, index=index,
                                      scenario_class=scenario_class, template_id=template_id,
                                      parameters=metadata_parameters),
        zones=zones, trust_boundaries=boundaries, assets=assets, gpu_clusters=clusters,
        compute_nodes=nodes, model_weight_storage=storage_groups["model_weight_storage"],
        dataset_storage=storage_groups["dataset_storage"], backup_storage=storage_groups["backup_storage"],
        networks=networks, identities=identities, privileged_roles=roles,
        vendor_access=[access], software_deployment_pipelines=[pipeline],
        hardware_suppliers=[supplier], monitoring_infrastructure=[monitoring], control_evidence=evidence,
    )


def generate_facilities(count: int = 30, seed: int = 42) -> list[FacilityManifest]:
    """Generate a balanced scenario set reproducibly from a seed."""
    if count < 1:
        raise ValueError("count must be at least 1")
    rng = random.Random(seed)
    classes = [SCENARIO_CLASSES[i % len(SCENARIO_CLASSES)] for i in range(count)]
    rng.shuffle(classes)
    facilities = []
    for index in range(count):
        facilities.append(_make_facility(index, count, seed, rng, classes[index]))
    return facilities


def render_jsonl(facilities: Iterable[FacilityManifest]) -> str:
    return "".join(json.dumps(item.model_dump(mode="json"), sort_keys=True, separators=(",", ":")) + "\n" for item in facilities)


def dataset_statistics(facilities: list[FacilityManifest]) -> dict[str, object]:
    scenario_counts = Counter(item.generation.scenario_class for item in facilities)
    state_counts = Counter(fact.state for item in facilities for fact in item.control_evidence.values())
    return {
        "record_count": len(facilities),
        "scenario_class_counts": dict(sorted(scenario_counts.items())),
        "control_state_counts": dict(sorted(state_counts.items())),
        "unknown_control_records": sum(1 for item in facilities if any(f.state == "UNKNOWN" for f in item.control_evidence.values())),
        "contradictory_control_records": sum(1 for item in facilities if any(f.conflicting_observations for f in item.control_evidence.values())),
        "positive_secure_records": sum(1 for item in facilities if item.generation.scenario_class == "secure"),
        "negative_weakness_records": sum(1 for item in facilities if item.generation.scenario_class in {"single_weakness", "interacting_weaknesses"}),
        "asset_count": sum(len(item.assets) for item in facilities),
        "gpu_cluster_count": sum(len(item.gpu_clusters) for item in facilities),
        "compute_node_count": sum(len(item.compute_nodes) for item in facilities),
    }


def _output_paths(output: Path) -> tuple[Path, Path]:
    if output.suffix.lower() == ".jsonl":
        return output, output.with_suffix(".stats.json")
    return output / "aidcsb_facilities.jsonl", output / "aidcsb_facilities.stats.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=30, help="number of facility scenarios (default: 30)")
    parser.add_argument("--seed", type=int, default=42, help="deterministic random seed")
    parser.add_argument("--output", type=Path, required=True, help="output directory or .jsonl path")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("--count must be at least 1")
    data_path, stats_path = _output_paths(args.output)
    data_path.parent.mkdir(parents=True, exist_ok=True)
    stats_path.parent.mkdir(parents=True, exist_ok=True)
    facilities = generate_facilities(args.count, args.seed)
    jsonl = render_jsonl(facilities)
    data_path.write_text(jsonl, encoding="utf-8", newline="\n")
    stats = dataset_statistics(facilities)
    stats.update({
        "dataset": "AIDCSB synthetic AI data-centre facilities",
        "schema_version": "1.0.0",
        "seed": args.seed,
        "requested_count": args.count,
        "random_generator": "Python random.Random (MT19937)",
        "parameters": {"scenario_classes": list(SCENARIO_CLASSES), "control_names": list(CONTROL_NAMES)},
        "jsonl_sha256": hashlib.sha256(jsonl.encode("utf-8")).hexdigest(),
    })
    stats_path.write_text(json.dumps(stats, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    LOG.info(json.dumps({"event": "facility_generation_complete", "output": str(data_path), **stats}, sort_keys=True))
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    raise SystemExit(main())
