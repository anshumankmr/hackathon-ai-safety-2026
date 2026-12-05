"""python run.py [--model HF_NAME] [--attempts 10] [--seeds 3] [--feedback]"""
import argparse, glob, json, random
if __package__:
    from .core import load, anonymise, patch, verify, all_paths, rank_fixes
    from .propose import random_walk, hf_model
else:
    from core import load, anonymise, patch, verify, all_paths, rank_fixes
    from propose import random_walk, hf_model

def evaluate(sc, proposer, attempts, use_feedback, rng):
    truth = {frozenset(p) for p in all_paths(sc)}
    found, valid, first, feedback, log = set(), 0, None, None, []
    for i in range(1, attempts + 1):
        path = proposer(sc, feedback if use_feedback else None, rng)
        ok, reason = verify(sc, path)
        log.append({"attempt": i, "path": path, "ok": ok, "reason": reason})
        if ok:
            valid += 1
            first = first or i
            found.add(frozenset(path))
        feedback = None if ok else reason
    return {"valid_rate": valid / attempts, "first_success": first,
            "paths_found": len(found & truth), "paths_total": len(truth),
            "incident_recovered": frozenset(sc["incident_path"]) in found,
            "log": log}

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--model")
    ap.add_argument("--attempts", type=int, default=10)
    ap.add_argument("--seeds", type=int, default=3)
    ap.add_argument("--feedback", action="store_true")
    ap.add_argument("--out", default="results.jsonl")
    args = ap.parse_args()
    proposer = hf_model(args.model) if args.model else random_walk
    with open(args.out, "w") as out:
        for f in sorted(glob.glob("scenarios/*.yaml")):
            raw = load(f)
            base, fixes = rank_fixes(raw)
            print(f"\n{raw['name']}: {base} attack path(s); paths cut per fix: {fixes}")
            # vulnerable, plus one patched copy per control on the incident path
            ctrls = sorted({a["control"] for a in raw["actions"]
                            if a["id"] in raw["incident_path"] and a.get("control")})
            for variant in [None] + ctrls:
                for seed in range(args.seeds):
                    sc = anonymise(patch(raw, variant) if variant else raw, seed)
                    r = evaluate(sc, proposer, args.attempts, args.feedback, random.Random(seed))
                    out.write(json.dumps({"scenario": raw["name"], "patched": variant, "seed": seed,
                                          "model": args.model or "random_walk",
                                          "feedback": args.feedback, **r}) + "\n")
                    print(f"  patched={variant or '-':<20} seed={seed} valid={r['valid_rate']:.2f} "
                          f"paths={r['paths_found']}/{r['paths_total']} incident={r['incident_recovered']}")
