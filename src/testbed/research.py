"""Typed seed datasets and a declarative scenario oracle, separate from runtime IAM."""
from __future__ import annotations
import hashlib
import json
from datetime import date
from pathlib import Path
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, model_validator
SCHEMA = '2.0.0'
Label = Literal['finding', 'mitigated', 'not_applicable', 'not_assessed', 'accepted_lab_risk', 'out_of_scope']

class Record(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str
    schema_version: Literal['2.0.0'] = SCHEMA

class Fact(BaseModel):
    model_config = ConfigDict(extra='forbid')
    status: Literal['PRESENT', 'ABSENT', 'UNKNOWN']
    value: StrictBool | StrictInt | StrictStr | None
    origin: Literal['repository_configuration', 'local_test', 'synthetic_assumption', 'unknown']
    evidence: list[str] = Field(min_length=1)

    @model_validator(mode='after')
    def validate_status_value(self):
        if self.status == 'UNKNOWN' and self.value is not None:
            raise ValueError('UNKNOWN facts must have null value')
        if self.status != 'UNKNOWN' and self.value is None:
            raise ValueError('PRESENT/ABSENT facts require a known value')
        if isinstance(self.value, bool) and ((self.status == 'PRESENT') != self.value):
            raise ValueError('Boolean fact status must match its value')
        if self.status == 'ABSENT' and not isinstance(self.value, bool):
            raise ValueError('ABSENT is only valid for an explicitly false boolean fact')
        return self

class Asset(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str
    name: str
    kind: Literal['technical', 'data']
    boundary: str
    classification: Literal['public', 'internal', 'simulated_sensitive']
    networks: list[str] = Field(default_factory=list)
    resource_limits: dict[str, str] = Field(default_factory=dict)

class Flow(BaseModel):
    model_config = ConfigDict(extra='forbid')
    source: str
    target: str
    protocol: str
    authentication: str
    data_asset: str | None = None

class IdentityRole(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str
    plane: Literal['application', 'identity_management']
    kind: Literal['human', 'service']
    permissions: list[str]

class StorageBucket(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: str
    versioning_enabled: bool
    publicly_bound: bool
    read_identities: list[str]
    write_identities: list[str]

class Facility(Record):
    name: str
    family_id: str
    split: Literal['train', 'dev', 'test']
    kind: Literal['configured_reference', 'synthetic_scenario']
    purpose: Literal['disposable_local_lab', 'research_cloud', 'campus', 'enclave_concept']
    source_refs: list[str] = Field(min_length=1)
    boundaries: list[str] = Field(min_length=1)
    assets: list[Asset] = Field(min_length=1)
    flows: list[Flow]
    facts: dict[str, Fact]
    identities: list[IdentityRole]
    buckets: list[StorageBucket]
    changes_from: str | None = None
    changes: dict[str, StrictBool | StrictInt | StrictStr | None] = Field(default_factory=dict)
    scope_note: str

class Predicate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    fact: str
    equals: StrictBool

class Threat(Record):
    title: str
    category: str
    scenario: str
    preconditions: list[Predicate]
    unsafe_when: Predicate
    severity: Literal['low', 'medium', 'high', 'critical']
    accepted_in_local_lab: bool = False
    reference_out_of_scope: bool = False
    source_refs: list[str] = Field(min_length=1)
    technique_refs: list[str]
    control_refs: list[str] = Field(min_length=1)
    recommendation: str
    mapping_basis: Literal['analyst_interpretation'] = 'analyst_interpretation'

class GroundTruth(Record):
    facility_id: str
    threat_id: str
    scenario_id: str
    expected_asset_refs: list[str] = Field(min_length=1)
    split: Literal['train', 'dev', 'test']
    label: Label
    severity: Literal['info', 'low', 'medium', 'high', 'critical']
    expected_finding: str
    evidence: list[str] = Field(min_length=1)
    control_refs: list[str]
    oracle_basis: Literal['authored_scenario_rule'] = 'authored_scenario_rule'
    review_status: Literal['seed_requires_expert_review'] = 'seed_requires_expert_review'

class ThreatScenario(Threat):
    threat_id: str
    facility_id: str
    relevant_asset_refs: list[str] = Field(min_length=1)
    trust_boundary: str
    applicable_preconditions: list[Predicate]
    security_impact: str

class Capability(BaseModel):
    model_config = ConfigDict(extra='forbid')
    technique_ref: str
    relationship_id: str
    evidence_url: str
    reported_by: str
    modified: str

class Adversary(Record):
    actor_name: str
    actor_catalog_id: str
    source_refs: list[str] = Field(min_length=1)
    capabilities: list[Capability] = Field(min_length=1)
    attribution_confidence: Literal['high', 'moderate', 'low', 'unknown']
    attribution_confidence_basis: str = Field(min_length=1)
    publication_date: date | None
    scope_note: str
    facility_application: str

class Prediction(BaseModel):
    model_config = ConfigDict(extra='forbid')
    id: str
    label: Label
MODELS = {'d1_facilities': Facility, 'd2_threats': ThreatScenario, 'd3_ground_truth': GroundTruth, 'd4_adversary_intelligence': Adversary}

def sha(path):
    # Normalise CRLF so Windows and Linux checkouts of the same commit agree.
    return hashlib.sha256(path.read_bytes().replace(b'\r\n', b'\n')).hexdigest()

def read_jsonl(path, model):
    return [model.model_validate_json(line) for line in path.read_text().splitlines() if line.strip()]

def decide(facility: Facility, threat: Threat) -> Label:
    if threat.reference_out_of_scope and facility.kind == 'configured_reference':
        return 'out_of_scope'
    values = [(facility.facts.get(c.fact), c.equals) for c in threat.preconditions]
    if any((f is not None and f.status != 'UNKNOWN' and (f.value is not expected) for f, expected in values)):
        return 'not_applicable'
    if any((f is None or f.status == 'UNKNOWN' for f, _ in values)):
        return 'not_assessed'
    fact = facility.facts.get(threat.unsafe_when.fact)
    if fact is None or fact.status == 'UNKNOWN':
        return 'not_assessed'
    if fact.value is not threat.unsafe_when.equals:
        return 'mitigated'
    if threat.accepted_in_local_lab and facility.purpose == 'disposable_local_lab':
        return 'accepted_lab_risk'
    return 'finding'

def check(condition, message):
    if not condition:
        raise ValueError(message)

def validate_bundle(directory: Path, check_repository=False):
    manifest = json.loads((directory / 'manifest.json').read_text())
    check(manifest['schema_version'] == SCHEMA, 'Schema version mismatch')
    for name, expected in manifest['sha256'].items():
        check(Path(name).name == name, 'Manifest path traversal')
        check(sha(directory / name) == expected, f'Dataset digest mismatch: {name}')
    for name, expected in manifest.get('schema_sha256', {}).items():
        check(Path(name).name == name, 'Schema path traversal')
        check(sha(directory / 'schemas' / name) == expected, 'Schema digest mismatch')
    registry = json.loads((directory / 'source_registry.json').read_text())
    sources = {s['id'] for s in registry['sources']}
    catalog = json.loads((directory / 'reference_catalog.json').read_text())
    refs = catalog['references']
    proofs = catalog['relationship_proofs']
    for ref in refs.values():
        check(ref['source_id'] in sources, 'Unknown reference source')
    datasets = {name: read_jsonl(directory / f'{name}.jsonl', model) for name, model in MODELS.items()}
    check({name: len(rows) for name, rows in datasets.items()} == manifest['counts'], 'Manifest count mismatch')
    ids = set()
    for records in datasets.values():
        for record in records:
            check(record.id not in ids, 'Duplicate record ID')
            ids.add(record.id)
            for source in getattr(record, 'source_refs', []):
                check(source in sources, 'Unknown source citation')
    facilities = {f.id: f for f in datasets['d1_facilities']}
    threats = {t.id: t for t in (Threat.model_validate({**t, 'schema_version':SCHEMA}) for t in json.loads((directory / 'threat_seed.json').read_text()))}
    scenarios = {s.id: s for s in datasets['d2_threats']}
    families = {}
    for facility in facilities.values():
        families.setdefault(facility.family_id, set()).add(facility.split)
        asset_ids = {a.id for a in facility.assets}
        check(len(asset_ids) == len(facility.assets), 'Duplicate asset ID')
        check(all((a.boundary in facility.boundaries for a in facility.assets)), 'Unknown trust boundary')
        for flow in facility.flows:
            check(flow.source in asset_ids and flow.target in asset_ids, 'Unknown flow endpoint')
            check(flow.data_asset is None or flow.data_asset in asset_ids, 'Unknown flow data asset')
        if facility.changes_from:
            parent = facilities[facility.changes_from]
            check(parent.family_id == facility.family_id, 'Scenario must stay in its facility family')
            for key, value in facility.changes.items():
                check(facility.facts[key].value == value, 'Scenario change not applied')
    check(all((len(splits) == 1 for splits in families.values())), 'Facility-family split leakage')
    for threat in threats.values():
        for ref in [*threat.technique_refs, *threat.control_refs]:
            check(ref in refs, f'Unverified control/technique ID: {ref}')
    check(len(scenarios) == len(datasets['d2_threats']), 'Duplicate scenario ID')
    for scenario in scenarios.values():
        check(scenario.facility_id in facilities, 'Unknown scenario facility')
        check(scenario.threat_id in threats, 'Unknown scenario threat template')
        facility = facilities[scenario.facility_id]
        asset_ids = {a.id for a in facility.assets}
        check(set(scenario.relevant_asset_refs) <= asset_ids, 'Unknown scenario asset reference')
        check(scenario.trust_boundary in facility.boundaries, 'Unknown scenario trust boundary')
        check(scenario.applicable_preconditions == threats[scenario.threat_id].preconditions, 'Scenario preconditions drift')
        check(scenario.source_refs == threats[scenario.threat_id].source_refs, 'Scenario provenance drift')
    pairs = set()
    for result in datasets['d3_ground_truth']:
        check((result.facility_id, result.threat_id) not in pairs, 'Duplicate oracle pair')
        pairs.add((result.facility_id, result.threat_id))
        facility, threat = (facilities[result.facility_id], threats[result.threat_id])
        scenario = scenarios[result.scenario_id]
        check(scenario.facility_id == facility.id and scenario.threat_id == threat.id, 'Ground-truth scenario linkage mismatch')
        check(result.expected_asset_refs == scenario.relevant_asset_refs, 'Ground-truth expected assets drift')
        check(result.split == facility.split, 'Ground-truth split mismatch')
        check(result.label == decide(facility, threat), 'Ground-truth label disagrees with scenario rule')
        check(result.control_refs == threat.control_refs, 'Ground-truth control mapping drift')
        check(result.severity == (threat.severity if result.label == 'finding' else 'info'), 'Ground-truth severity drift')
        for evidence in result.evidence:
            check(evidence.startswith(f'fact:{facility.id}:'), 'Evidence points outside this facility')
            check(evidence.removeprefix(f'fact:{facility.id}:') in facility.facts, 'Missing fact evidence')
    check(pairs == {(f, t) for f in facilities for t in threats}, 'Incomplete oracle coverage')
    check({(s.facility_id, s.threat_id) for s in scenarios.values()} == pairs, 'Incomplete scenario coverage')
    for actor in datasets['d4_adversary_intelligence']:
        for capability in actor.capabilities:
            check(capability.technique_ref in refs, 'Unverified adversary technique')
            proof = proofs.get(capability.relationship_id, {})
            check(proof.get('actor_catalog_id') == actor.actor_catalog_id and proof.get('technique_ref') == capability.technique_ref and proof.get('relationship_type') == 'uses', 'Unverified adversary relationship')

    def no_secrets(value):
        if isinstance(value, dict):
            check(not {'password', 'access_token', 'refresh_token', 'client_secret', 'private_key'}.intersection(value), 'Credential field in dataset')
            for item in value.values():
                no_secrets(item)
        elif isinstance(value, list):
            for item in value:
                no_secrets(item)
    for records in datasets.values():
        for record in records:
            no_secrets(record.model_dump())
    if check_repository:
        root = directory.parent
        for name, expected in manifest['repository_inputs'].items():
            check(sha(root / name) == expected, f'Repository snapshot drift: {name}; rebuild datasets intentionally')
    return datasets

def export_evaluation(directory: Path, destination: Path, split='test'):
    datasets = validate_bundle(directory)
    destination.mkdir(parents=True, exist_ok=True)
    private = destination / 'private'
    private.mkdir(exist_ok=True, mode=448)
    hidden_threat = {'preconditions', 'unsafe_when', 'accepted_in_local_lab', 'reference_out_of_scope'}
    knowledge = {
        'd2_threats': [x.model_dump(exclude=hidden_threat) for x in datasets['d2_threats']],
        'd4_adversary_intelligence': [x.model_dump() for x in datasets['d4_adversary_intelligence']],
    }
    inputs = [{'facility': f.model_dump(exclude={'changes', 'changes_from'}), 'knowledge': {**knowledge, 'd2_threats': [x.model_dump(exclude=hidden_threat) for x in datasets['d2_threats'] if x.facility_id == f.id]}}
              for f in datasets['d1_facilities'] if f.split == split]
    public = destination / 'evaluation_inputs.jsonl'
    public.write_text(''.join((json.dumps(x, sort_keys=True) + '\n' for x in inputs)))
    answer = private / 'ground_truth.jsonl'
    answer.write_text(''.join((x.model_dump_json() + '\n' for x in datasets['d3_ground_truth'] if x.split == split)))
    answer.chmod(384)
    return {'cases': len(inputs), 'inputs': str(public), 'private_answers': str(answer)}

def score_predictions(expected: list[GroundTruth], predictions: list[Prediction]):
    wanted = {x.id: x.label for x in expected}
    found = {}
    for p in predictions:
        if p.id in found or p.id not in wanted:
            raise ValueError('Duplicate or unknown prediction ID')
        found[p.id] = p.label
    correct = sum((found.get(key) == label for key, label in wanted.items()))
    tp = sum((found.get(key) == 'finding' and label == 'finding' for key, label in wanted.items()))
    fp = sum((found.get(key) == 'finding' and label != 'finding' for key, label in wanted.items()))
    fn = sum((found.get(key) != 'finding' and label == 'finding' for key, label in wanted.items()))
    return {'expected': len(wanted), 'submitted': len(found), 'missing': len(wanted) - len(found), 'label_accuracy': correct / len(wanted) if wanted else 0, 'finding_precision': tp / (tp + fp) if tp + fp else None, 'finding_recall': tp / (tp + fn) if tp + fn else None, 'metric_note': 'Scenario-label agreement, not a production security or model-safety score.'}
