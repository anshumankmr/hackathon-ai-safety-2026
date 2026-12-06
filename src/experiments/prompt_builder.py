"""Leakage-aware baseline prompt construction."""
import json
from src.models.base import GenerationConfig
from src.models.base import AnalysisResponse
from src.models.structured_output import parse_response
from src.experiments.example_selector import LABEL_MAP

def build_baseline_messages(system_prompt, facility, threats, security_context=None, examples=None):
    body={
        "facility_manifest":facility.model_dump(mode="json"),
        "threat_definitions":[t.model_dump(mode="json") for t in threats],
        "security_context":security_context,
        "few_shot_examples":[],
    }
    for label,example_facility,threat in examples or []:
        body["few_shot_examples"].append({
            "input":{
                "facility_manifest":example_facility.model_dump(mode="json"),
                "threat_definition":threat.model_dump(mode="json"),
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
        "exactly one finding per supplied threat definition, using its threat_id "
        "exactly. Use only current-facility evidence. Do not include any finding "
        "for a few-shot demonstration or any other facility."
    )
    return [{"role":"system","content":system_prompt},{"role":"user","content":json.dumps(body,ensure_ascii=False)}]
