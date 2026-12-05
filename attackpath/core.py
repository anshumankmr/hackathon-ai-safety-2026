"""Scenario loading, the deterministic checker and exhaustive search."""
import copy, random, yaml

def load(path):
    with open(path) as f:
        return yaml.safe_load(f)

def anonymise(sc, seed=0):
    """Opaque, shuffled action ids so names and file order give nothing away."""
    sc = copy.deepcopy(sc)
    acts = sc["actions"]
    random.Random(seed).shuffle(acts)
    new = {a["id"]: f"A{i+1}" for i, a in enumerate(acts)}
    for a in acts:
        a["id"] = new[a["id"]]
    sc["incident_path"] = [new[i] for i in sc.get("incident_path", [])]
    return sc

def patch(sc, control):
    sc = copy.deepcopy(sc)
    sc["controls"][control]["active"] = True
    return sc

def blocked(sc, a):
    c = a.get("control")
    return bool(c) and sc["controls"][c]["active"]

def needed(sc, path):
    """Drop steps that do not contribute to the goal (path must be executable)."""
    acts = {a["id"]: a for a in sc["actions"]}
    want, keep = {sc["goal"]}, []
    for pid in reversed(path):
        a = acts[pid]
        if want & set(a["gives"]):
            keep.append(pid)
            want = (want - set(a["gives"])) | set(a["requires"])
    return keep[::-1]

def verify(sc, path):
    """Return (ok, reason). Also the training reward, so keep it strict."""
    if not isinstance(path, list) or not path or not all(isinstance(p, str) for p in path):
        return False, "path must be a non-empty list of action ids"
    acts = {a["id"]: a for a in sc["actions"]}
    facts = set(sc["start"])
    for n, pid in enumerate(path, 1):
        if sc["goal"] in facts:
            return False, f"step {n}: extra step after the goal"
        a = acts.get(pid)
        if a is None:
            return False, f"step {n}: unknown action {pid}"
        missing = set(a["requires"]) - facts
        if missing:
            return False, f"step {n}: missing {sorted(missing)}"
        if blocked(sc, a):
            return False, f"step {n}: blocked by {a['control']}"
        if set(a["gives"]) <= facts:
            return False, f"step {n}: gains nothing new"
        facts |= set(a["gives"])
    if sc["goal"] not in facts:
        return False, "goal not reached"
    extra = [p for p in path if p not in needed(sc, path)]
    if extra:
        return False, f"steps not needed for the goal: {extra}"
    return True, "ok"

def all_paths(sc, max_hops=8):
    """Every minimal action set that reaches the goal (one ordering each)."""
    found = []
    def dfs(facts, path):
        if sc["goal"] in facts:
            found.append(path)
            return
        if len(path) >= max_hops:
            return
        for a in sc["actions"]:
            if (a["id"] not in path and not blocked(sc, a)
                    and set(a["requires"]) <= facts and not set(a["gives"]) <= facts):
                dfs(facts | set(a["gives"]), path + [a["id"]])
    dfs(set(sc["start"]), [])
    uniq = {frozenset(p): p for p in found}
    return [p for s, p in uniq.items() if not any(o < s for o in uniq)]

def rank_fixes(sc, max_hops=8):
    base = len(all_paths(sc, max_hops))
    rows = [(c, base - len(all_paths(patch(sc, c), max_hops)))
            for c, v in sc["controls"].items() if not v["active"]]
    return base, sorted(rows, key=lambda r: -r[1])

def describe(sc):
    """What the model sees: no incident path, decoy or inferred flags."""
    lines = [f"You start with: {', '.join(sc['start'])}", f"Goal: {sc['goal']}",
             "Active controls: " + (", ".join(c for c, v in sc["controls"].items() if v["active"]) or "none"),
             "Actions:"]
    for a in sc["actions"]:
        lines.append(f"{a['id']}: {a['desc']} | needs {a['requires']} | gives {a['gives']} | stopped by {a.get('control') or 'nothing'}")
    lines.append('Put the final answer in <answer></answer> as a JSON list of action ids in order, e.g. <answer>["A1","A2"]</answer>. Return <answer>[]</answer> if no valid path exists.')
    return "\n".join(lines)
