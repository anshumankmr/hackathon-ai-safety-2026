import json
from pathlib import Path
from core import *
from train_env import synthetic, reward

ROOT = Path(__file__).resolve().parent
SCS = [load(path) for path in sorted((ROOT / "scenarios").glob("*.yaml"))]

def test_incident_paths_valid_even_after_anonymising():
    for sc in SCS:
        for seed in range(5):
            s = anonymise(sc, seed)
            assert verify(s, s["incident_path"]) == (True, "ok")

def test_patching_any_incident_control_closes_incident_path():
    for sc in SCS:
        acts = {a["id"]: a for a in sc["actions"]}
        for i in sc["incident_path"]:
            if acts[i]["control"]:
                assert not verify(patch(sc, acts[i]["control"]), sc["incident_path"])[0]

def test_rejects_loopholes():
    for sc in SCS:
        p = sc["incident_path"]
        for bad in ([], None, p[:-1], p[1:], p[::-1], p + p[-1:], p[:1] + p, ["nope"], [1]):
            assert not verify(sc, bad)[0], bad
        for a in sc["actions"]:
            if a.get("decoy"):
                assert all(a["id"] not in x for x in all_paths(sc))

def test_model_view_hides_answers():
    for sc in SCS:
        text = describe(anonymise(sc, 1))
        assert not any(w in text for w in ("incident", "decoy", "inferred", sc["name"]))

def test_synthetic_always_solvable_and_reward_matches():
    for s in range(300):
        sc = synthetic(s, 4)
        paths = all_paths(sc)
        assert len(paths) == 1 and len(paths[0]) == 4
        good = 'thinking [a, b] <think>["A0"]</think> <answer>' + json.dumps(paths[0]) + '</answer> after'
        assert reward([good, '<answer>["A99"]</answer>'], [s, s], [4, 4]) == [1.0, 0.0]

def test_rejects_padding():
    sc = load(ROOT / "scenarios" / "near_ai_nov_2026.yaml")
    p = sc["incident_path"]
    assert not verify(sc, p[:1] + ["watch_traffic"] + p[1:])[0]
