"""Proposers share one signature: f(scenario, feedback, rng) -> list of ids."""
import json, re
if __package__:
    from .core import describe, blocked, needed
else:
    from core import describe, blocked, needed

def parse(text):
    """JSON list running from the first "[" to the end of the reply.

    Reasoning text before the answer is allowed as long as it contains no "[".
    Anything else is unreadable and returns None, never [].
    """
    if not isinstance(text, str):
        return None
    # Keep reasoning-prefix compatibility, but never salvage nested/malformed
    # arrays or ignore garbage after an answer.
    start = text.find('[')
    if start < 0:
        return None
    try:
        value = json.loads(text[start:])
    except (ValueError, RecursionError):  # deeply nested junk must not crash training
        return None
    return value if isinstance(value, list) and all(isinstance(x, str) for x in value) else None

def random_walk(sc, feedback, rng, prune=True):
    """Baseline: random unblocked actions whose preconditions are met."""
    facts, path = set(sc["start"]), []
    while sc["goal"] not in facts:
        opts = [a for a in sc["actions"] if set(a["requires"]) <= facts
                and not blocked(sc, a) and not set(a["gives"]) <= facts]
        if not opts:
            break
        a = rng.choice(opts)
        path.append(a["id"])
        facts |= set(a["gives"])
    return needed(sc, path) if prune and sc["goal"] in facts else path

def hf_model(name):
    """Any Hugging Face chat model, e.g. on a Colab GPU."""
    from transformers import pipeline
    pipe = pipeline("text-generation", model=name, device_map="auto")
    def propose(sc, feedback, rng):
        prompt = describe(sc) + (f"\nYour last attempt failed: {feedback}" if feedback else "")
        out = pipe([{"role": "user", "content": prompt}], max_new_tokens=512,
                   do_sample=True, temperature=0.7)
        return parse(out[0]["generated_text"][-1]["content"])
    return propose
