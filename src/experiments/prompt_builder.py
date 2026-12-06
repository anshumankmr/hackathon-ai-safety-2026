"""Leakage-aware baseline prompt construction."""
import json
from src.models.base import GenerationConfig
from src.models.base import AnalysisResponse
from src.models.structured_output import parse_response
from src.experiments.example_selector import LABEL_MAP

def _threat_prompt_record(threat):
    """Keep the scenario record key distinct from its external threat ID."""
    record=threat.model_dump(mode="json")
    record["scenario_id"]=record.pop("id")
    return record

def _assessment_facts(facility):
    """Expose explicit tri-state facts and canonical fact evidence references."""
    facts=[]
    for key,fact in facility.facts.items():
        facts.append({
            "fact_key":key,
            "status":fact.status,
            "value":fact.value,
            "evidence_refs":[f"fact:{facility.id}:{key}"],
        })
    return facts

def build_baseline_messages(system_prompt, facility, threats, security_context=None, examples=None):
    body={
        "facility_manifest":facility.model_dump(mode="json"),
        "assessment_facts":_assessment_facts(facility),
        "threat_definitions":[_threat_prompt_record(t) for t in threats],
        "security_context":security_context,
        "few_shot_examples":[],
    }
    for label,example_facility,threat in examples or []:
        body["few_shot_examples"].append({
            "input":{
                "facility_manifest":example_facility.model_dump(mode="json"),
                "assessment_facts":_assessment_facts(example_facility),
                "threat_definition":_threat_prompt_record(threat),
            },
            "expected_output":{
                "threat_id":label.threat_id,
                "classification":LABEL_MAP[label.label],
                "affected_assets":label.expected_asset_refs,
                "evidence_refs":label.evidence,
                "severity":None,
                "confidence":None,
                "uncertainties":[],
                "mapped_controls":label.control_refs,
                "recommended_actions":[],
                "explanation":label.expected_finding,
            },
        })
    body["few_shot_guidance"]=(
        "The few_shot_examples are demonstrations from other training facilities. "
        "Use them only to learn response format and classification style. Never copy "
        "their threat IDs, facility facts, evidence, assets, or findings. Return "
        "findings only for the threat_definitions supplied for the current "
        "facility_manifest."
        if body["few_shot_examples"]
        else "No few-shot demonstrations are provided."
    )
    body["current_assessment_request"]=(
        "Assess each unique threat_definition for this facility_manifest. Return "
        "exactly one finding per supplied threat definition. Copy the external "
        "threat_id property exactly; scenario_id is only a scenario record key. "
        "Evaluate each predicate against assessment_facts.status and value. Use "
        "only current-facility evidence and its canonical evidence_refs. Do not "
        "include any finding for a few-shot demonstration or another facility."
    )
    return [{"role":"system","content":system_prompt},{"role":"user","content":json.dumps(body,ensure_ascii=False)}]
