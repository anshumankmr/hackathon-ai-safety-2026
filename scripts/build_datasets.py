"""Build deterministic D1–D4 research seed data. Never changes running infrastructure."""
import copy
import json
from pathlib import Path
import sys
import yaml
from testbed.auth import PERMISSIONS
from testbed.research import Facility, GroundTruth, Threat, ThreatScenario, MODELS, decide, sha, validate_bundle

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / 'datasets'
AS_OF = '2026-12-05'


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def main():
    compose = yaml.safe_load((ROOT / 'compose.yaml').read_text())
    realm = json.loads((ROOT / 'infra/keycloak/realm.json').read_text())
    inference_policy = json.loads((ROOT / 'infra/minio/policies/inference.json').read_text())
    researcher_policy = json.loads((ROOT / 'infra/minio/policies/researcher.json').read_text())
    sources = ['sl5', 'rand', 'nist', 'threagile']
    facts = {
        'model.weights_present': True,
        'storage.human_raw_model_read': False,
        'model.integrity_verified': True,
        'identity.admin_separated': True,
        'identity.jwt_validated': True,
        'network.storage_public': bool(compose['services']['minio'].get('ports')),
        'network.local_gateway_count': sum(bool(s.get('ports')) for s in compose['services'].values()),
        'identity.rsa_signing_bits': int(realm['components']['org.keycloak.keys.KeyProvider'][0]['config']['keySize'][0]),
        'identity.access_token_seconds': realm['accessTokenLifespan'],
        'audit.independent_tamper_protection': False,
        'transport.tls': False,
        'identity.synthetic_credentials': True,
        'supply_chain.complete_input_verification': False,
        'training.external_data_enabled': False,
        'training.external_data_screened': None,
        'host.model_confidentiality_validated': None,
        'inference.available': True,
        'inference.extraction_resistance_validated': None,
        'physical.facility_in_scope': True,
        'physical.entry_resistance_validated': None,
    }
    # Cross-check assumptions used by the authored reference model, not a substitute for live tests.
    assert all(a.startswith('s3:Get') for s in inference_policy['Statement'] for a in s['Action'])
    assert any(s['Effect']=='Deny' and 's3:*' in s['Action'] for s in researcher_policy['Statement'])
    assert compose['networks']['data']['internal']
    assert facts['identity.rsa_signing_bits'] == 4096
    services = [n for n in compose['services'] if n not in ['volume-init','monitor-init','storage-init','test-runner']]
    assets = [dict(id=n, name=n, kind='technical', boundary='data' if n in ['minio','postgres'] else 'monitoring' if n == 'prometheus' else 'application', classification='internal',networks=compose['services'][n]['networks'],resource_limits={k:str(compose['services'][n][k]) for k in ['mem_limit','cpus'] if k in compose['services'][n]}) for n in services]
    assets += [dict(id='external-client',name='User client',kind='technical',boundary='edge',classification='public')]
    assets += [dict(id='facility-site',name='Synthetic facility site (logical placeholder)',kind='technical',boundary='physical',classification='simulated_sensitive')]
    assets += [dict(id='model-weights',name='Synthetic classifier weights',kind='data',boundary='data',classification='simulated_sensitive'),
               dict(id='audit-records',name='Application audit records',kind='data',boundary='data',classification='internal')]
    assets += [dict(id=b,name=b,kind='data',boundary='data',classification='internal') for b in ['training-datasets','model-checkpoints','audit-artifacts','backups']]
    flows = [dict(source='external-client',target='gateway',protocol='HTTP',authentication='User JWT after login',data_asset=None),
             dict(source='gateway',target='inference',protocol='HTTP',authentication='OIDC JWT',data_asset=None),
             dict(source='admin-gateway',target='keycloak',protocol='HTTP',authentication='Realm-management JWT',data_asset=None),
             dict(source='inference',target='minio',protocol='S3 over HTTP',authentication='Scoped SigV4 credentials',data_asset='model-weights'),
             dict(source='trainer',target='api',protocol='HTTP',authentication='Training service JWT',data_asset=None),
             dict(source='api',target='postgres',protocol='PostgreSQL',authentication='Control DB identity',data_asset=None),
             dict(source='audit',target='postgres',protocol='PostgreSQL',authentication='Audit DB identity',data_asset='audit-records'),
             dict(source='prometheus',target='inference',protocol='HTTP',authentication='Monitoring-only bearer',data_asset=None)]
    def record(id, name, family, split, purpose, values, *, parent=None, changes=None, reference=False):
        evidence = {}
        for key, value in values.items():
            if reference:
                origin = 'unknown' if value is None else 'repository_configuration'
                refs = ['repo:docs/ARCHITECTURE.md', 'repo:docs/VALIDATION.md']
                if key.startswith('identity.'): refs.append('repo:infra/keycloak/realm.json')
                if key.startswith('network.') or key.startswith('transport.'): refs.append('repo:compose.yaml')
            else:
                origin = 'unknown' if value is None else 'synthetic_assumption'
                refs = [f'scenario:{id}']
            status = 'UNKNOWN' if value is None else ('PRESENT' if value is not False else 'ABSENT')
            evidence[key] = {'status': status, 'value': value, 'origin': origin, 'evidence': refs}
        model_flows = copy.deepcopy(flows)
        if values['transport.tls']:
            for flow in model_flows:
                flow['protocol'] = flow['protocol'].replace('HTTP','HTTPS')
                if flow['protocol'] == 'PostgreSQL': flow['protocol'] = 'PostgreSQL over TLS'
        identities=[dict(name=r['name'],plane='application',kind='service' if 'Service Account' in r['name'] else 'human',permissions=sorted(k for k,v in PERMISSIONS.items() if r['name'] in v)) for r in realm['roles']['realm']]
        if not values['identity.admin_separated']:
            next(r for r in identities if r['name']=='Infrastructure Administrator')['permissions'] += ['identity:manage_users','identity:manage_roles']
        identities.append(dict(name='realm-management/realm-admin',plane='identity_management',kind='human',permissions=['users','roles','clients','sessions','keys','events']))
        readers={'model-weights':['lab-inference','lab-registry'],'training-datasets':[],'model-checkpoints':[],'audit-artifacts':['lab-auditor'],'backups':[]}
        writers={'model-weights':['lab-trainer'],'training-datasets':['lab-trainer'],'model-checkpoints':['lab-trainer'],'audit-artifacts':[],'backups':['lab-backup']}
        if values['storage.human_raw_model_read']:readers['model-weights'].append('lab-researcher')
        buckets=[dict(name=b,versioning_enabled=True,publicly_bound=values['network.storage_public'],read_identities=readers[b],write_identities=writers[b]) for b in readers]
        return Facility.model_validate(dict(id=id,schema_version='2.0.0',name=name,family_id=family,split=split,
            kind='configured_reference' if reference else 'synthetic_scenario',purpose=purpose,source_refs=sources,
            boundaries=['edge','application','data','monitoring','physical'],assets=assets,flows=model_flows,facts=evidence,identities=identities,buckets=buckets,
            changes_from=parent,changes=changes or {},scope_note='Software testbed or authored scenario only; physical, personnel, supply-chain and nation-state resistance are not established. No scenario is an executable deployment override.'))
    facilities=[]
    production = {**facts, 'transport.tls':True,'identity.synthetic_credentials':False,
                  'audit.independent_tamper_protection':True,'supply_chain.complete_input_verification':True}
    specs=[('LAB','train','disposable_local_lab',facts,[{}, {'storage.human_raw_model_read':True}, {'identity.jwt_validated':False}]),
           ('CLOUD','dev','research_cloud',production,[{}, {'network.storage_public':True}, {'model.integrity_verified':False}]),
           ('CAMPUS','test','campus',production,[{}, {'training.external_data_enabled':True,'training.external_data_screened':False}, {'identity.admin_separated':False}]),
           ('ENCLAVE','test','enclave_concept',production,[{}, {'supply_chain.complete_input_verification':False}, {'transport.tls':False}])]
    for family, split, purpose, base, variants in specs:
        for i, change in enumerate(variants, start=1):
            id=f'FAC-{family}-{i:02}'
            facilities.append(record(id,f'{family.title()} scenario {i}',family,split,purpose,{**base,**change},
                parent=f'FAC-{family}-01' if i>1 else None,changes=change,reference=family=='LAB' and i==1))
    threats=[Threat.model_validate({**t, 'schema_version':'2.0.0'}) for t in json.loads((DEST / 'threat_seed.json').read_text())]
    asset_map = {
        'TH-001':['model-weights','minio'], 'TH-002':['model-weights','inference'], 'TH-003':['keycloak','api'],
        'TH-004':['gateway','keycloak'], 'TH-005':['minio','external-client'], 'TH-006':['audit','audit-records'],
        'TH-007':['gateway','inference'], 'TH-008':['keycloak','api'], 'TH-009':['trainer','model-checkpoints'],
        'TH-010':['trainer','training-datasets'], 'TH-011':['facility-site','model-weights'],
        'TH-012':['inference','model-weights'], 'TH-013':['facility-site']}
    boundary_map = {'TH-001':'data','TH-002':'data','TH-003':'application','TH-004':'application','TH-005':'edge',
        'TH-006':'monitoring','TH-007':'application','TH-008':'application','TH-009':'application','TH-010':'data',
        'TH-011':'physical','TH-012':'application','TH-013':'physical'}
    impact_map = {t.id: f"Security impact described by authored scenario: {t.scenario}" for t in threats}
    scenarios=[]
    for facility in facilities:
        asset_ids={a.id for a in facility.assets}
        for threat in threats:
            scenarios.append(ThreatScenario.model_validate({**threat.model_dump(),
                'id':f'SC-{facility.id}-{threat.id}','facility_id':facility.id,'threat_id':threat.id,
                'relevant_asset_refs':[a for a in asset_map[threat.id] if a in asset_ids],
                'trust_boundary':boundary_map[threat.id],
                'applicable_preconditions':[p.model_dump() for p in threat.preconditions],
                'security_impact':impact_map[threat.id]}))
    outcomes=[]
    for facility in facilities:
        for threat in threats:
            scenario=next(s for s in scenarios if s.facility_id==facility.id and s.threat_id==threat.id)
            label=decide(facility,threat)
            used=list(dict.fromkeys([p.fact for p in threat.preconditions]+[threat.unsafe_when.fact]))
            outcomes.append(GroundTruth(id=f'GT-{facility.id}-{threat.id}',facility_id=facility.id,threat_id=threat.id,
                scenario_id=scenario.id,expected_asset_refs=scenario.relevant_asset_refs,
                split=facility.split,label=label,severity=threat.severity if label=='finding' else 'info',
                expected_finding=f'{label}: {threat.title}. Evidence is limited to the stated facts; this is an authored scenario oracle.',
                evidence=[f'fact:{facility.id}:{k}' for k in used],control_refs=threat.control_refs))
    actors=[MODELS['d4_adversary_intelligence'].model_validate({**a, 'schema_version':'2.0.0',
        'attribution_confidence':'unknown',
        'attribution_confidence_basis':'The selected public ATT&CK uses relationships provide no calibrated attribution confidence for this record.',
        'publication_date':None}) for a in json.loads((DEST / 'adversary_seed.json').read_text())]
    bundles={'d1_facilities':facilities,'d2_threats':scenarios,'d3_ground_truth':outcomes,'d4_adversary_intelligence':actors}
    for name, records in bundles.items():
        (DEST / f'{name}.jsonl').write_text(''.join(x.model_dump_json()+'\n' for x in records))
    schema_dir=DEST/'schemas';schema_dir.mkdir(exist_ok=True)
    for name, model in MODELS.items(): write_json(schema_dir/f'{name}.schema.json',model.model_json_schema())
    tracked=['scripts/build_datasets.py','src/testbed/research.py','src/testbed/app.py','src/testbed/worker.py','infra/postgres/init.sql','infra/minio/init.sh','infra/nginx/nginx.conf','infra/admin-gateway/nginx.conf','infra/minio/policies/researcher.json','infra/minio/policies/registry.json','compose.yaml','infra/keycloak/realm.json','infra/minio/policies/inference.json','infra/minio/policies/trainer.json','src/testbed/auth.py','src/testbed/model.py']
    files=[f'{name}.jsonl' for name in bundles]+['source_registry.json','reference_catalog.json','threat_seed.json','adversary_seed.json']
    manifest={'schema_version':'2.0.0','release':'fakews-research-seed-1.0.0','as_of':AS_OF,
        'counts':{name:len(records) for name,records in bundles.items()},'sha256':{f:sha(DEST/f) for f in files},
        'repository_inputs':{f:sha(ROOT/f) for f in tracked},
        'schema_sha256':{p.name:sha(p) for p in sorted(schema_dir.glob('*.json'))},
        'split_policy':'All members of a facility family share one split. This tiny seed is not a statistically representative benchmark.',
        'ground_truth_status':'Rule-generated authored scenario labels; not expert-adjudicated security ground truth.',
        'execution_safety':'Variants describe facts only. No deployment mutation, attack tool or LLM agent is included.'}
    write_json(DEST/'manifest.json',manifest)
    validate_bundle(DEST,check_repository=True)
    print(json.dumps({'release':manifest['release'],'counts':manifest['counts'],'validated':True}))

if __name__=='__main__':main()
