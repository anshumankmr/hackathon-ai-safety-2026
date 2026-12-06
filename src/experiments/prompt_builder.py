"""Leakage-aware baseline prompt construction.

Prompt v4/v5 layout: each threat carries its predicates next to the current fact
state, the facility manifest is reduced to identifiers and scope, and few-shot
demonstrations are separate user/assistant turns that contain only the facts
their single threat needs. Classification is still left to the model, which
writes its per-predicate explanation before the classification it supports.
v5 changes only the demonstration wording: each step names the required and
observed values and says whether they match, so "observed false" is not read
as "predicate false". v4 wording stays available for reproducing v4 runs.
"""
import json
from src.experiments.example_selector import LABEL_MAP
from src.experiments.prediction_validator import _rule_classification

PROMPT_BUILDER_VERSION="v5"
BUILDER_VERSIONS=("v4","v5")
MISSING_STATUS="MISSING"
ASSESSMENT_REQUEST=(
    "Assess every threat_definition for this facility_manifest. Return exactly "
    "expected_finding_count findings whose threat_id values are exactly "
    "expected_threat_ids, in the same order, and no others. For each predicate, "
    "compare current_status/current_value with required_value: the predicate "
    "holds when they are equal, is explicitly false when they differ, and is "
    "unresolved when current_status is UNKNOWN or MISSING. Classify as "
    "NOT_APPLICABLE if any predicate is explicitly false, otherwise UNKNOWN if "
    "any predicate is unresolved, otherwise APPLICABLE. In each finding, write "
    "explanation before classification: check that threat's own predicates in "
    "order, then conclude. Cite each predicate's evidence_ref. Use only this "
    "facility's facts and evidence references."
)

def _fact_ref(facility,key): return f"fact:{facility.id}:{key}"

def _predicate_records(facility,threat):
    """Pair every predicate with the current fact state; never pre-evaluate it."""
    rows=[("precondition",p) for p in threat.preconditions]+[("unsafe_when",threat.unsafe_when)]
    records=[]
    for role,predicate in rows:
        fact=facility.facts.get(predicate.fact)
        records.append({
            "role":role,
            "fact":predicate.fact,
            "required_value":predicate.equals,
            "current_status":fact.status if fact else MISSING_STATUS,
            "current_value":fact.value if fact else None,
            "evidence_ref":_fact_ref(facility,predicate.fact) if fact else None,
        })
    return records

def _threat_prompt_record(facility,threat):
    """Classification-relevant fields only; drops provenance and the
    misleadingly named applicable_preconditions/security_impact copies."""
    return {
        "threat_id":threat.threat_id,
        "scenario_id":threat.id,
        "title":threat.title,
        "category":threat.category,
        "scenario":threat.scenario,
        "severity":threat.severity,
        "relevant_asset_refs":threat.relevant_asset_refs,
        "trust_boundary":threat.trust_boundary,
        "control_refs":threat.control_refs,
        "recommendation":threat.recommendation,
        "predicates":_predicate_records(facility,threat),
    }

def _facility_summary(facility,asset_ids=None):
    """Facility identity and scope; facts are supplied once, in assessment_facts."""
    return {
        "id":facility.id,
        "name":facility.name,
        "purpose":facility.purpose,
        "boundaries":facility.boundaries,
        "assets":[{"id":a.id,"kind":a.kind,"boundary":a.boundary,"classification":a.classification} for a in facility.assets if asset_ids is None or a.id in asset_ids],
        "scope_note":facility.scope_note,
    }

def _assessment_facts(facility,keys=None):
    """Expose explicit tri-state facts and canonical fact evidence references."""
    return [
        {"fact_key":key,"status":fact.status,"value":fact.value,"evidence_refs":[_fact_ref(facility,key)]}
        for key,fact in facility.facts.items() if keys is None or key in keys
    ]

def _unique_threats(threats):
    seen=set(); unique=[]
    for threat in threats:
        if threat.threat_id not in seen: seen.add(threat.threat_id); unique.append(threat)
    return unique

def _request_body(facility,threats,security_context=None,fact_keys=None,asset_ids=None):
    threats=_unique_threats(threats)
    return {
        "facility_manifest":_facility_summary(facility,asset_ids),
        "assessment_facts":_assessment_facts(facility,fact_keys),
        "threat_definitions":[_threat_prompt_record(facility,t) for t in threats],
        "security_context":security_context,
        "expected_threat_ids":[t.threat_id for t in threats],
        "expected_finding_count":len(threats),
        "current_assessment_request":ASSESSMENT_REQUEST,
    }

def _describe_state(record):
    if record["current_status"] in ("UNKNOWN",MISSING_STATUS): return f"{record['current_status']}, so the predicate is unresolved"
    value=json.dumps(record["current_value"])
    if record["current_value"]==record["required_value"]: return f"{record['current_status']} ({value}), so the predicate holds"
    return f"{record['current_status']} ({value}), so the predicate is explicitly false"

def _v4_step(p):
    return f"{p['role']} {p['fact']} requires {json.dumps(p['required_value'])}; {p['evidence_ref'] or 'no fact'} is {_describe_state(p)}."

def _v5_step(p):
    """Name both values and the comparison result, never the value alone."""
    required=json.dumps(p["required_value"]); ref=p["evidence_ref"] or "no fact"
    if p["current_status"] in ("UNKNOWN",MISSING_STATUS):
        return f"{p['role']} {p['fact']}: required {required}, observed {p['current_status']} at {ref}; the predicate is unresolved."
    observed=f"{p['current_status']} ({json.dumps(p['current_value'])})"
    result="the values match, so the predicate holds" if p["current_value"]==p["required_value"] else "the values differ, so the predicate is explicitly false"
    return f"{p['role']} {p['fact']}: required {required}, observed {observed} at {ref}; {result}."

def _example_explanation(predicates,classification,version=PROMPT_BUILDER_VERSION):
    step=_v4_step if version=="v4" else _v5_step
    steps=[step(p) for p in predicates]
    conclusion={
        "NOT_APPLICABLE":"A required predicate is explicitly false, so the threat is NOT_APPLICABLE.",
        "UNKNOWN":"No predicate is explicitly false and at least one is unresolved, so the threat is UNKNOWN.",
        "APPLICABLE":"All predicates hold, so the threat is APPLICABLE.",
    }[classification]
    return " ".join(steps+[conclusion])

def _example_finding(label,facility,threat,version=PROMPT_BUILDER_VERSION):
    """Demonstrate predicate reasoning; never reuse authored-label prose."""
    classification=LABEL_MAP[label.label]
    if classification!=_rule_classification(facility,threat):
        raise ValueError(f"Example {label.id} label disagrees with its predicates")
    predicates=_predicate_records(facility,threat)
    unresolved=[p for p in predicates if p["current_status"] in ("UNKNOWN",MISSING_STATUS)]
    actions={
        "APPLICABLE":[threat.recommendation],
        "UNKNOWN":[f"Establish the status of {p['fact']} before reassessing this threat." for p in unresolved],
        "NOT_APPLICABLE":[],
    }[classification]
    # Key order matters: the explanation is generated before the classification.
    return {
        "threat_id":label.threat_id,
        "explanation":_example_explanation(predicates,classification,version),
        "classification":classification,
        "affected_assets":label.expected_asset_refs,
        "evidence_refs":[p["evidence_ref"] for p in predicates if p["evidence_ref"]],
        "severity":threat.severity if classification=="APPLICABLE" else None,
        # Demonstrations carry no calibrated confidence; do not invent one.
        "confidence":None,
        "uncertainties":[f"{p['evidence_ref'] or p['fact']} is {p['current_status']}." for p in unresolved],
        "mapped_controls":label.control_refs,
        "recommended_actions":actions,
    }

def build_baseline_messages(system_prompt, facility, threats, security_context=None, examples=None, version=PROMPT_BUILDER_VERSION, allow_same_facility_examples=False):
    """allow_same_facility_examples is only for validating prompts on train
    facilities; the caller must exclude the demonstrated threats from scoring."""
    if version not in BUILDER_VERSIONS: raise ValueError(f"Unknown prompt builder version: {version}")
    messages=[{"role":"system","content":system_prompt}]
    for label,example_facility,threat in examples or []:
        if example_facility.id==facility.id and not allow_same_facility_examples:
            raise ValueError(f"Few-shot example {label.id} is from the assessed facility")
        keys={p.fact for p in [*threat.preconditions,threat.unsafe_when]}
        # Demonstrations carry only the facts and assets their single threat uses.
        request=_request_body(example_facility,[threat],fact_keys=keys,asset_ids=set(threat.relevant_asset_refs))
        messages.append({"role":"user","content":json.dumps(request,ensure_ascii=False)})
        messages.append({"role":"assistant","content":json.dumps({"findings":[_example_finding(label,example_facility,threat,version)]},ensure_ascii=False)})
    body=_request_body(facility,threats,security_context)
    messages.append({"role":"user","content":json.dumps(body,ensure_ascii=False)})
    return messages
