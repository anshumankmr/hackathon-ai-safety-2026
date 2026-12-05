"""Proposers share one signature: f(scenario, feedback, rng) -> list of ids."""
import json, re
if __package__:
    from .core import describe, blocked, needed
else:
    from core import describe, blocked, needed

# The last complete block wins, so an earlier draft or a <think> section cannot
# override the submitted answer, and a missing close-tag cannot be guessed.
_ANSWER = re.compile(r'<answer>(.*?)</answer>', re.DOTALL)


def parse(text):
    """JSON list of action ids from the last <answer>...</answer> block.

    Reasoning may contain brackets and <think> blocks. Text after the closing
    tag is ignored. [] inside the block is a real answer; a missing or invalid
    block returns None, never [].
    """
    if not isinstance(text, str):
        return None
    blocks = _ANSWER.findall(text)
    if not blocks:
        return None
    try:
        value = json.loads(blocks[-1].strip())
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
