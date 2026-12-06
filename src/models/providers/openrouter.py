"""OpenRouter chat provider for baseline_runner. Reuses the request code in
src/experiments/guardrail_attack.py; the key comes from OPENROUTER_API_KEY."""
import json
import os

from src.experiments.guardrail_attack import call


class OpenRouterProvider:
    def __init__(self, config):
        self.model_cfg = config['model']
        self.ledger = []  # one entry per HTTP attempt: finish_reason, tokens, cost, seconds
        self.loaded = False

    def load_model(self):
        self.loaded = True

    def generate(self, messages, generation_config):
        raw, finish = call(self.model_cfg['id'], messages, generation_config.max_new_tokens,
                           generation_config.temperature, self.ledger, seed=generation_config.seed,
                           extra={"top_p": generation_config.top_p,
                                  "repetition_penalty": generation_config.repetition_penalty})
        last = self.ledger[-1]
        log = os.environ.get('OPENROUTER_CALL_LOG')  # finish_reason and cost; Usage only takes token counts
        if log:
            with open(log, 'a', encoding='utf-8') as stream:
                stream.write(json.dumps(last) + '\n')
        return raw, {'prompt_tokens': last.get('prompt_tokens'), 'generated_tokens': last.get('completion_tokens')}

    def unload_model(self):
        self.loaded = False

    def get_model_metadata(self):
        return {'model_id': self.model_cfg['id'], 'revision': self.model_cfg.get('revision'), 'loaded': self.loaded,
                'served_by': 'openrouter', 'precision': 'provider default (not 4-bit local)'}
