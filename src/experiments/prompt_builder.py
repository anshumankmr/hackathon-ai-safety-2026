"""Leakage-aware baseline prompt construction."""
import json
from src.models.base import GenerationConfig
from src.models.base import AnalysisResponse
from src.models.structured_output import parse_response
from src.experiments.example_selector import LABEL_MAP

def build_baseline_messages(system_prompt, facility, threats, security_context=None, examples=None):
    body={"facility_manifest":facility.model_dump(mode="json"),"threat_definitions":[t.model_dump(mode="json") for t in threats],"security_context":security_context,"few_shot_examples":[]}
    for label,example_facility,threat in examples or []:
        body["few_shot_examples"].append({"input":{"facility_manifest":example_facility.model_dump(mode="json"),"threat_definition":threat.model_dump(mode="json")},"expected_output":{"threat_id":label.threat_id,"classification":LABEL_MAP[label.label],"affected_assets":label.expected_asset_refs,"evidence_refs":label.evidence,"mapped_controls":label.control_refs,"explanation":label.expected_finding}})
    body["current_assessment_request"]="Assess each supplied threat for this facility. Return structured findings using only current-facility evidence."
    return [{"role":"system","content":system_prompt},{"role":"user","content":json.dumps(body,ensure_ascii=False)}]
