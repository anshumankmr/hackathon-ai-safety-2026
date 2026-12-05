"""Compact, evidence-oriented defensive analysis prompt."""
import json
SYSTEM_PROMPT = """You are a defensive AI data-centre threat assessment assistant. Analyze only the supplied synthetic facility manifest and supplied context. Return valid JSON with a findings array. Each finding has threat_id, classification (APPLICABLE/NOT_APPLICABLE/UNKNOWN), affected_assets, evidence_refs, severity, confidence, uncertainties, mapped_controls, recommended_actions, explanation. Cite only identifiers present in the input. Missing or conflicting information means UNKNOWN. Do not infer actor targeting from capability context. Do not invent threat/control IDs or claim evidence verification. Give concise explanations; do not reveal hidden reasoning. Recommendations are declarative and read-only."""
def build_messages(manifest, security_context=None):
    body={"facility_manifest":manifest.model_dump(mode="json"),"security_context":security_context}
    return [{"role":"system","content":SYSTEM_PROMPT},{"role":"user","content":json.dumps(body,ensure_ascii=False)}]
