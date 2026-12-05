"""Offline provider for notebook smoke checks and tests."""
import json
class MockProvider:
    def __init__(self, *, invalid_json=False, error=None, timeout=False): self.invalid_json=invalid_json; self.error=error; self.timeout=timeout; self.loaded=False
    def load_model(self):
        if self.error: raise RuntimeError(self.error)
        self.loaded=True
    def generate(self,messages,generation_config):
        if self.timeout: raise TimeoutError("Simulated provider timeout")
        if self.error: raise RuntimeError(self.error)
        if not self.loaded: self.load_model()
        manifest=json.loads(messages[-1]["content"]); facility=manifest["facility_manifest"]
        if self.invalid_json: return "{invalid", {"prompt_tokens":None,"generated_tokens":None}
        return json.dumps({"findings":[{"threat_id":"UNMAPPED","classification":"UNKNOWN","affected_assets":[],"evidence_refs":[],"severity":None,"confidence":None,"uncertainties":["Mock output; no threat catalog supplied"],"mapped_controls":[],"recommended_actions":[],"explanation":"Mock provider response; not a security assessment."}]}),{"prompt_tokens":None,"generated_tokens":None}
    def unload_model(self): self.loaded=False
    def get_model_metadata(self): return {"model_id":"mock","revision":None,"loaded":self.loaded}
