"""Deterministic few-shot selection restricted to the training split."""
import random
LABEL_MAP={"finding":"APPLICABLE","accepted_lab_risk":"APPLICABLE","mitigated":"NOT_APPLICABLE","not_applicable":"NOT_APPLICABLE","not_assessed":"UNKNOWN","out_of_scope":"UNKNOWN"}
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
