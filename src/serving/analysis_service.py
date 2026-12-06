"""Live facility analysis: the model assesses each threat, the predicate verifier checks it.

POST /analyses with {"facility": <Facility>, "threats": [<ThreatScenario>] (optional)} returns
202 {"job_id"}; poll GET /analyses/{job_id}. Generation takes minutes, longer than tunnel timeouts.
Without threats, the 13 catalogue threats are bound to the submitted facility, so a new or
changed facility is analysed fresh, never looked up. The verifier only checks the model's
classification against each threat's predicate; it does not replace the model's explanation.

Environment: SERVICE_TOKEN (required bearer token), EXPERIMENT_CONFIG (default few-shot v4),
MODEL_CONFIG (override, e.g. configs/model_foundation_sec.yaml), MOCK=1 for GPU-free wiring.
"""
from __future__ import annotations
import hmac, os, threading, time, uuid
from pathlib import Path
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from src.data.io import read_yaml
from src.experiments.baseline_runner import read_rows
from src.experiments.example_selector import select_examples
from src.experiments.prediction_validator import _rule_classification, validate_prediction_semantics
from src.experiments.prompt_builder import build_baseline_messages
from src.models.base import GenerationConfig
from src.models.llm_factory import create_provider
from src.models.providers.mock import MockProvider
from src.models.structured_output import parse_response
from src.testbed.research import Facility, GroundTruth, ThreatScenario

class AnalysisRequest(BaseModel):
    facility: Facility
    threats: list[ThreatScenario] | None = None

def bind_catalogue(facility: Facility, catalogue: list[ThreatScenario]) -> list[ThreatScenario]:
    """Attach the catalogue threats to a facility the datasets have never seen."""
    return [t.model_copy(update={"id":f"SC-{facility.id}-{t.threat_id}","facility_id":facility.id}) for t in catalogue]

class Analyser:
    def __init__(self, config_path="configs/experiments/few_shot.yaml", model_config=None, mock=False):
        cfg=read_yaml(Path(config_path)); self.cfg=cfg
        self.model_cfg=read_yaml(Path(model_config or cfg["model_config"]))
        self.prompt=Path(cfg["system_prompt"]).read_text(encoding="utf-8").strip()
        self.version=cfg.get("prompt_builder_version","v4")
        facilities={x.id:x for x in read_rows(cfg["facility_dataset"],Facility)}
        threats=read_rows(cfg["threat_dataset"],ThreatScenario); by_scenario={t.id:t for t in threats}
        reference=next(iter(facilities))
        self.catalogue=[t for t in threats if t.facility_id==reference]
        self.examples=[]
        if cfg["experiment_type"]=="few_shot":
            labels=read_rows(cfg["ground_truth_dataset"],GroundTruth)
            selected=select_examples(labels,facilities,int(cfg.get("number_of_examples",3)),cfg.get("example_selector_seed",42))
            self.examples=[(x,facilities[x.facility_id],by_scenario[x.scenario_id]) for x in selected]
        self.generation=GenerationConfig.model_validate({**self.model_cfg.get("generation",{}),**cfg.get("generation",{})})
        self.provider=MockProvider() if mock else create_provider(model_config or cfg["model_config"])
        self.provider.load_model(); self.lock=threading.Lock()

    def analyse(self, facility: Facility, threats: list[ThreatScenario] | None = None) -> dict:
        threats=threats or bind_catalogue(facility,self.catalogue)
        messages=build_baseline_messages(self.prompt,facility,threats,examples=self.examples,version=self.version)
        meta=self.provider.get_model_metadata(); started=time.perf_counter()
        with self.lock: raw,usage=self.provider.generate(messages,self.generation)
        latency=(time.perf_counter()-started)*1000
        parsed=parse_response(raw,facility_id=facility.id,model_id=meta.get("model_id","unknown"),model_version=meta.get("revision"),
                              usage={k:v for k,v in usage.items() if k!="gpu_metrics"},latency_ms=latency,
                              generation_settings=self.generation.model_dump(),gpu_metrics=usage.get("gpu_metrics",{}))
        findings={}
        for f in parsed.model_dump(mode="json")["findings"]: findings.setdefault(f["threat_id"],f)
        assessments=[]
        for t in threats:
            f=findings.get(t.threat_id,{}); verifier=_rule_classification(facility,t); got=f.get("classification","MISSING")
            assessments.append({"threat_id":t.threat_id,"title":t.title,"severity":t.severity,"model_classification":got,
                                "verifier_classification":verifier,"agrees":got==verifier,"model_confidence":f.get("confidence"),
                                "model_explanation":f.get("explanation"),"evidence_refs":f.get("evidence_refs",[]),
                                "recommended_actions":f.get("recommended_actions",[])})
        return {"facility_id":facility.id,"model_id":parsed.model_id,"prompt_version":self.cfg.get("prompt_version"),
                "latency_ms":round(latency),"disagreements":sum(not a["agrees"] for a in assessments),
                "assessments":assessments,"semantic_validation":validate_prediction_semantics(facility,threats,parsed)}

def create_app(analyser: Analyser | None = None, token: str | None = None) -> FastAPI:
    token=token or os.environ.get("SERVICE_TOKEN")
    if not token: raise RuntimeError("Set SERVICE_TOKEN before starting the analysis service")
    analyser=analyser or Analyser(os.environ.get("EXPERIMENT_CONFIG","configs/experiments/few_shot.yaml"),
                                  os.environ.get("MODEL_CONFIG"),os.environ.get("MOCK")=="1")
    app=FastAPI(title="AI-DC Sentinel analysis service")
    def authorise(authorization: str = Header(default="")):
        if not hmac.compare_digest(authorization,f"Bearer {token}"): raise HTTPException(status_code=401,detail="Invalid token")
    @app.get("/health")
    def health(): return {"status":"ok","model":analyser.provider.get_model_metadata().get("model_id")}
    jobs={}
    def work(job_id, request):
        try: jobs[job_id]={"status":"done","result":analyser.analyse(request.facility,request.threats)}
        except Exception as exc: jobs[job_id]={"status":"failed","error":repr(exc)}
    @app.post("/analyses",status_code=202,dependencies=[Depends(authorise)])
    def submit(request: AnalysisRequest):
        if any(x.facility_id==request.facility.id for x,_,_ in analyser.examples):
            raise HTTPException(status_code=422,detail="Facility is a few-shot demonstration source")
        job_id=str(uuid.uuid4()); jobs[job_id]={"status":"running"}
        threading.Thread(target=work,args=(job_id,request),daemon=True).start()
        return {"job_id":job_id}
    @app.get("/analyses/{job_id}",dependencies=[Depends(authorise)])
    def result(job_id: str):
        if job_id not in jobs: raise HTTPException(status_code=404,detail="Unknown job")
        return jobs[job_id]
    return app
