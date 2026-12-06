"""Deterministic few-shot selection restricted to the training split."""
import random
LABEL_MAP={"finding":"APPLICABLE","accepted_lab_risk":"APPLICABLE","mitigated":"NOT_APPLICABLE","not_applicable":"NOT_APPLICABLE","not_assessed":"UNKNOWN","out_of_scope":"UNKNOWN"}
# v5 demonstrations cover each required/observed combination of unsafe_when,
# including the missing-control case (required false, observed ABSENT).
REQUIRED_SHAPES=(("APPLICABLE",False,"ABSENT"),("APPLICABLE",True,"PRESENT"),("NOT_APPLICABLE",False,"PRESENT"),("UNKNOWN",None,None))
def select_examples(labels, facilities, count=3, seed=42):
    train=[x for x in labels if x.split=="train"]
    rng=random.Random(seed); rng.shuffle(train)
    selected=[]; covered=set(); used_facilities=set()
    for label in train:
        facility=facilities.get(label.facility_id)
        if facility is None or facility.split!="train" or facility.id in used_facilities: continue
        category=LABEL_MAP[label.label]
        if category not in covered:
            selected.append(label); covered.add(category); used_facilities.add(facility.id)
        if len(selected)==count: break
    if len(selected)<count:
        for label in train:
            if len(selected)>=count: break
            facility=facilities.get(label.facility_id)
            if facility and facility.split=="train" and facility.id not in used_facilities:
                selected.append(label); used_facilities.add(facility.id)
    if len(selected)!=count: raise ValueError(f"Need {count} distinct training-facility examples; found {len(selected)}")
    return selected
def example_shape(label, facility, threat):
    classification=LABEL_MAP[label.label]
    if classification=="UNKNOWN": return (classification,None,None)
    fact=facility.facts.get(threat.unsafe_when.fact)
    return (classification,threat.unsafe_when.equals,fact.status if fact else "MISSING")
def select_examples_by_shape(labels, facilities, threats_by_scenario, seed=42):
    """One train-split demonstration per REQUIRED_SHAPES entry, preferring distinct facilities."""
    train=[x for x in labels if x.split=="train" and x.facility_id in facilities and facilities[x.facility_id].split=="train"]
    rng=random.Random(seed); rng.shuffle(train)
    selected=[]; used_facilities=set()
    for shape in REQUIRED_SHAPES:
        matches=[x for x in train if x not in selected and example_shape(x,facilities[x.facility_id],threats_by_scenario[x.scenario_id])==shape]
        if not matches: raise ValueError(f"No training example with shape {shape}")
        label=next((x for x in matches if x.facility_id not in used_facilities),matches[0])
        selected.append(label); used_facilities.add(label.facility_id)
    return selected
