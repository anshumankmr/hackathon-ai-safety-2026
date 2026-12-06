"""Synthetic AIDCSB FacilityManifest contract.

All identifiers and values in this module are generated locally. The schema
contains no source-framework control identifiers or real network endpoints.
"""
from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from src.data.models import SentinelModel


ScenarioClass = Literal[
    "secure", "single_weakness", "interacting_weaknesses", "incomplete", "contradictory"
]
ConfigState = Literal["PRESENT", "ABSENT", "UNKNOWN"]


class GenerationMetadata(SentinelModel):
    generator: Literal["aidcsb.synthetic_facility.v1"] = "aidcsb.synthetic_facility.v1"
    seed: int
    requested_count: int = Field(ge=1)
    index: int = Field(ge=0)
    scenario_class: ScenarioClass
    template_id: str = Field(min_length=1)
    parameters: dict[str, str | int | bool | list[str] | dict[str, str]]


class PhysicalZone(SentinelModel):
    id: str
    zone_type: Literal["perimeter", "loading", "operations", "compute_hall", "restricted_storage"]
    access_tier: Literal["public", "staff", "restricted", "critical"]


class TrustBoundary(SentinelModel):
    id: str
    zone_refs: list[str] = Field(min_length=1)


class FacilityAsset(SentinelModel):
    id: str
    kind: Literal[
        "gpu_cluster", "compute_node", "model_weight_storage", "dataset_storage",
        "backup_storage", "network", "pipeline", "monitoring",
    ]
    zone_ref: str
    trust_boundary_ref: str
    classification: Literal["internal", "restricted", "synthetic_sensitive"]


class GPUCluster(SentinelModel):
    id: str
    asset_ref: str
    compute_node_refs: list[str] = Field(min_length=1)
    zone_ref: str
    network_refs: list[str] = Field(min_length=1)


class ComputeNode(SentinelModel):
    id: str
    asset_ref: str
    gpu_cluster_ref: str
    zone_ref: str
    network_refs: list[str] = Field(min_length=1)
    service_identity_ref: str


class StorageSystem(SentinelModel):
    id: str
    asset_ref: str
    network_ref: str
    reader_identity_refs: list[str] = Field(min_length=1)
    writer_identity_refs: list[str] = Field(min_length=1)
    versioning_enabled: bool | None
    isolated_from_research_network: bool | None


class FacilityNetwork(SentinelModel):
    id: str
    asset_ref: str
    plane: Literal["research", "management", "storage", "monitoring"]
    trust_boundary_ref: str
    segmentation_state: ConfigState = "PRESENT"
    external_route: Literal["none", "synthetic_gateway"] = "none"


class FacilityIdentity(SentinelModel):
    id: str
    identity_type: Literal["human", "service", "vendor"]
    synthetic: Literal[True] = True
    authentication_state: ConfigState


class PrivilegedRole(SentinelModel):
    id: str
    identity_refs: list[str] = Field(min_length=1)
    privilege_scope_asset_refs: list[str] = Field(min_length=1)
    mfa_state: ConfigState


class VendorAccess(SentinelModel):
    vendor_ref: str
    identity_ref: str
    asset_refs: list[str] = Field(min_length=1)
    time_bounded: bool | None
    approval_state: ConfigState


class SoftwarePipeline(SentinelModel):
    id: str
    asset_ref: str
    network_ref: str
    identity_ref: str
    deploys_to_asset_refs: list[str] = Field(min_length=1)
    artifact_provenance_state: ConfigState


class HardwareSupplier(SentinelModel):
    id: str
    supplies_asset_refs: list[str] = Field(min_length=1)
    integrity_verification_state: ConfigState


class MonitoringSystem(SentinelModel):
    id: str
    asset_ref: str
    network_ref: str
    watches_asset_refs: list[str] = Field(min_length=1)
    alerting_state: ConfigState


class ControlEvidence(SentinelModel):
    state: ConfigState
    conflicting_observations: list[Literal["PRESENT", "ABSENT"]] = Field(default_factory=list)
    evidence_refs: list[str] = Field(min_length=1)
    evidence_note: str = Field(min_length=1)

    @model_validator(mode="after")
    def ensure_contradiction_is_explicit(self):
        if self.conflicting_observations and set(self.conflicting_observations) != {"PRESENT", "ABSENT"}:
            raise ValueError("Contradictory evidence must contain both PRESENT and ABSENT")
        if self.conflicting_observations and self.state != "UNKNOWN":
            raise ValueError("Conflicting observations must resolve to UNKNOWN")
        return self


class FacilityManifest(SentinelModel):
    """Complete synthetic facility description used by the scenario generator."""

    facility_id: str
    schema_version: Literal["1.0.0"] = "1.0.0"
    name: str
    generation: GenerationMetadata
    zones: list[PhysicalZone] = Field(min_length=1)
    trust_boundaries: list[TrustBoundary] = Field(min_length=1)
    assets: list[FacilityAsset] = Field(min_length=1)
    gpu_clusters: list[GPUCluster] = Field(min_length=1)
    compute_nodes: list[ComputeNode] = Field(min_length=1)
    model_weight_storage: list[StorageSystem] = Field(min_length=1)
    dataset_storage: list[StorageSystem] = Field(min_length=1)
    backup_storage: list[StorageSystem] = Field(min_length=1)
    networks: list[FacilityNetwork] = Field(min_length=1)
    identities: list[FacilityIdentity] = Field(min_length=1)
    privileged_roles: list[PrivilegedRole] = Field(min_length=1)
    vendor_access: list[VendorAccess] = Field(min_length=1)
    software_deployment_pipelines: list[SoftwarePipeline] = Field(min_length=1)
    hardware_suppliers: list[HardwareSupplier] = Field(min_length=1)
    monitoring_infrastructure: list[MonitoringSystem] = Field(min_length=1)
    control_evidence: dict[str, ControlEvidence]

    @model_validator(mode="after")
    def validate_relationships(self):
        zone_ids = {item.id for item in self.zones}
        boundary_ids = {item.id for item in self.trust_boundaries}
        asset_ids = {item.id for item in self.assets}
        network_ids = {item.id for item in self.networks}
        identity_ids = {item.id for item in self.identities}
        cluster_ids = {item.id for item in self.gpu_clusters}
        node_ids = {item.id for item in self.compute_nodes}
        supplier_ids = {item.id for item in self.hardware_suppliers}
        unique_collections = [
            self.zones, self.trust_boundaries, self.assets, self.gpu_clusters, self.compute_nodes,
            self.networks, self.identities, self.privileged_roles, self.hardware_suppliers,
            self.software_deployment_pipelines, self.monitoring_infrastructure,
        ]
        if any(len({item.id for item in collection}) != len(collection) for collection in unique_collections):
            raise ValueError("Identifiers must be unique within each component collection")
        if len({item.id for item in [*self.model_weight_storage, *self.dataset_storage, *self.backup_storage]}) != len(self.model_weight_storage) + len(self.dataset_storage) + len(self.backup_storage):
            raise ValueError("Storage identifiers must be unique")
        assets_by_id = {item.id: item for item in self.assets}
        nodes_by_id = {item.id: item for item in self.compute_nodes}
        identities_by_id = {item.id: item for item in self.identities}
        clusters_by_id = {item.id: item for item in self.gpu_clusters}
        suppliers_by_id = {item.id: item for item in self.hardware_suppliers}
        for boundary in self.trust_boundaries:
            if not set(boundary.zone_refs) <= zone_ids:
                raise ValueError(f"Unknown zone reference in boundary {boundary.id}")
        for asset in self.assets:
            if asset.zone_ref not in zone_ids or asset.trust_boundary_ref not in boundary_ids:
                raise ValueError(f"Unknown zone or boundary on asset {asset.id}")
        for network in self.networks:
            if network.asset_ref not in asset_ids or network.trust_boundary_ref not in boundary_ids:
                raise ValueError(f"Unknown asset or boundary on network {network.id}")
            if assets_by_id[network.asset_ref].kind != "network":
                raise ValueError(f"Network {network.id} must reference a network asset")
        for cluster in self.gpu_clusters:
            if cluster.asset_ref not in asset_ids or cluster.zone_ref not in zone_ids:
                raise ValueError(f"Unknown asset or zone on GPU cluster {cluster.id}")
            if assets_by_id[cluster.asset_ref].kind != "gpu_cluster":
                raise ValueError(f"GPU cluster {cluster.id} must reference a GPU cluster asset")
            if not set(cluster.compute_node_refs) <= node_ids or not set(cluster.network_refs) <= network_ids:
                raise ValueError(f"Unknown node or network on GPU cluster {cluster.id}")
            if any(nodes_by_id[node_id].gpu_cluster_ref != cluster.id for node_id in cluster.compute_node_refs):
                raise ValueError(f"GPU cluster {cluster.id} and its compute nodes disagree")
        for node in self.compute_nodes:
            if node.asset_ref not in asset_ids or node.gpu_cluster_ref not in cluster_ids:
                raise ValueError(f"Unknown asset or cluster on compute node {node.id}")
            if not set(node.network_refs) <= network_ids or node.service_identity_ref not in identity_ids:
                raise ValueError(f"Unknown network or identity on compute node {node.id}")
            if assets_by_id[node.asset_ref].kind != "compute_node" or assets_by_id[node.asset_ref].zone_ref != node.zone_ref:
                raise ValueError(f"Compute node {node.id} asset type or zone does not match")
            if identities_by_id[node.service_identity_ref].identity_type != "service":
                raise ValueError(f"Compute node {node.id} must use a service identity")
        storages = [*self.model_weight_storage, *self.dataset_storage, *self.backup_storage]
        for storage in storages:
            if storage.asset_ref not in asset_ids or storage.network_ref not in network_ids:
                raise ValueError(f"Unknown asset or network on storage {storage.id}")
            if assets_by_id[storage.asset_ref].kind not in {"model_weight_storage", "dataset_storage", "backup_storage"}:
                raise ValueError(f"Storage {storage.id} must reference a storage asset")
            if not set(storage.reader_identity_refs + storage.writer_identity_refs) <= identity_ids:
                raise ValueError(f"Unknown identity on storage {storage.id}")
        for role in self.privileged_roles:
            if not set(role.identity_refs) <= identity_ids or not set(role.privilege_scope_asset_refs) <= asset_ids:
                raise ValueError(f"Unknown identity or asset on role {role.id}")
        for access in self.vendor_access:
            if access.vendor_ref not in supplier_ids or access.identity_ref not in identity_ids:
                raise ValueError("Unknown vendor or identity in vendor access")
            if not set(access.asset_refs) <= asset_ids:
                raise ValueError("Unknown asset in vendor access")
            if identities_by_id[access.identity_ref].identity_type != "vendor":
                raise ValueError("Vendor access must use a vendor identity")
        for supplier in self.hardware_suppliers:
            if not set(supplier.supplies_asset_refs) <= asset_ids:
                raise ValueError(f"Unknown supplied asset on supplier {supplier.id}")
        for pipeline in self.software_deployment_pipelines:
            if pipeline.asset_ref not in asset_ids or pipeline.network_ref not in network_ids:
                raise ValueError(f"Unknown asset or network on pipeline {pipeline.id}")
            if pipeline.identity_ref not in identity_ids or not set(pipeline.deploys_to_asset_refs) <= asset_ids:
                raise ValueError(f"Unknown identity or deployment target on pipeline {pipeline.id}")
            if assets_by_id[pipeline.asset_ref].kind != "pipeline":
                raise ValueError(f"Pipeline {pipeline.id} must reference a pipeline asset")
        for monitor in self.monitoring_infrastructure:
            if monitor.asset_ref not in asset_ids or monitor.network_ref not in network_ids:
                raise ValueError(f"Unknown asset or network on monitor {monitor.id}")
            if not set(monitor.watches_asset_refs) <= asset_ids:
                raise ValueError(f"Unknown monitored asset on {monitor.id}")
            if assets_by_id[monitor.asset_ref].kind != "monitoring":
                raise ValueError(f"Monitor {monitor.id} must reference a monitoring asset")
        for access in self.vendor_access:
            if not set(access.asset_refs) <= set(suppliers_by_id[access.vendor_ref].supplies_asset_refs):
                raise ValueError("Vendor access exceeds the synthetic supplier scope")
        return self
