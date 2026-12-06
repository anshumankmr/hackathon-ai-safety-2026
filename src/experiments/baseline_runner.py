"""Run reproducible zero-shot/few-shot inference baselines; never trains weights."""
from __future__ import annotations
import argparse, hashlib, json, datetime, time, uuid
from pathlib import Path
import sqlite3
from contextlib import closing
from src.data.io import read_yaml
from src.models.llm_factory import create_provider
from src.models.providers.mock import MockProvider
from src.models.base import GenerationConfig
from src.models.structured_output import parse_response
from src.testbed.research import Facility, ThreatScenario, GroundTruth
from src.experiments.example_selector import select_examples, select_examples_by_shape
from src.experiments.prompt_builder import build_baseline_messages
from src.experiments.prediction_validator import compare_authored_labels, validate_prediction_semantics
ROOT=Path(__file__).resolve().parents[2]
def sha(text): return hashlib.sha256(text.encode()).hexdigest()
def append(path,row):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("a",encoding="utf-8") as f: f.write(json.dumps(row,ensure_ascii=False)+"\n"); f.flush()
def resume_records(path, experiment_id):
    """Recover only an interrupted final write while holding the directory lock."""
    with path.open("r+b") as stream:
        while True:
            offset = stream.tell()
            line = stream.readline()
            if not line:
                return
            try:
                record = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                if line.endswith(b"\n"):
                    raise
                stream.truncate(offset)
                return
            if record["experiment_id"] != experiment_id:
                raise ValueError("Cannot resume predictions from another experiment")
            if not line.endswith(b"\n"):
                stream.write(b"\n")
            yield record


def run(config_path, limit=None, resume=False, seed=None, output_dir=None, mock=False, split=None, model_config=None, temperature=None, max_new_tokens=None, sampling_seed=None):
    cfg=read_yaml(Path(config_path))
    # Compare models on identical experiment configs by overriding only the model.
    model_config_path=model_config or cfg["model_config"]; model_cfg=read_yaml(Path(model_config_path))
    prompt=Path(cfg["system_prompt"]).read_text(encoding="utf-8").strip(); prompt_hash=sha(prompt); prompt_version=cfg.get("prompt_version","System Prompt v2"); builder_version=cfg.get("prompt_builder_version","v4")
    d1=read_rows(cfg["facility_dataset"],Facility); d2=read_rows(cfg["threat_dataset"],ThreatScenario); d3=read_rows(cfg["ground_truth_dataset"],GroundTruth)
    facilities={x.id:x for x in d1}; threats_by_fac={x:[] for x in facilities}
    for t in d2: threats_by_fac.setdefault(t.facility_id,[]).append(t)
    threats_by_scenario={t.id:t for t in d2}
    labels_by_facility={}
    for label in d3:
        labels_by_facility.setdefault(label.facility_id,[]).append(label)
    selector_seed=seed if seed is not None else cfg.get("example_selector_seed",cfg.get("seed",42))
    strategy=cfg.get("example_strategy","label_coverage")
    selected=[]
    if cfg["experiment_type"]=="few_shot":
        if strategy=="shape_coverage": selected=select_examples_by_shape(d3,facilities,threats_by_scenario,selector_seed)
        else: selected=select_examples(d3,facilities,int(cfg.get("number_of_examples",3)),selector_seed)
    split_name=split or cfg.get("facility_split","test")
    targets=[f for f in d1 if f.split==split_name]
    out=Path(output_dir or cfg["result_dir"]); out.mkdir(parents=True,exist_ok=True)
    with closing(sqlite3.connect(out / ".writer.sqlite", timeout=0)) as lock:
        try:
            lock.execute("BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode == sqlite3.SQLITE_BUSY:
                raise RuntimeError(f"Another writer is using {out}") from exc
            raise
        pred=out/"predictions.jsonl"; fail=out/"failures.jsonl"
        done=set()
        provider=MockProvider() if mock else create_provider(model_config_path); provider.load_model()
        try:
            meta=provider.get_model_metadata()
            # Precedence: model config < experiment config < explicit CLI overrides (for sweeps).
            overrides={k:v for k,v in {"temperature":temperature,"max_new_tokens":max_new_tokens,"seed":sampling_seed}.items() if v is not None}
            generation_values={**model_cfg.get("generation",{}),**cfg.get("generation",{}),**overrides}
            generation=GenerationConfig.model_validate(generation_values)
            try:
                import torch
                gpu_name=torch.cuda.get_device_name(0) if torch.cuda.is_available() else None
            except ImportError:
                gpu_name=None
            metadata={"experiment_id":str(uuid.uuid4()),"experiment_type":cfg["experiment_type"],"created_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),"model":meta,"model_config_path":model_config_path,"generation_overrides":overrides,"model_config":model_cfg,"prompt_version":prompt_version,"prompt_builder_version":builder_version,"prompt_hash":prompt_hash,"generation_config":generation.model_dump(),"facility_split":split_name,"example_strategy":strategy if selected else None,"seed":seed if seed is not None else cfg.get("seed",42),"gpu":gpu_name,"selected_example_ids":[x.id for x in selected],"example_selector_seed":selector_seed if selected else None,"number_of_examples":len(selected),"resume_skipped_successful":sorted(done)}
            meta_path=out/"metadata.json"
            dataset_keys = ("facility_dataset", "threat_dataset", "ground_truth_dataset")
            metadata["dataset_hashes"] = {
                key: hashlib.sha256(Path(cfg[key]).read_bytes()).hexdigest() for key in dataset_keys
            }
            example_rows = [(x, facilities[x.facility_id], threats_by_scenario[x.scenario_id]) for x in selected]
            requests = {
                f.id: build_baseline_messages(prompt, f, threats_by_fac[f.id], examples=example_rows,
                                              version=builder_version, allow_same_facility_examples=split_name == "train")
                for f in targets
            }
            metadata["request_hashes"] = {fid: sha(json.dumps(messages, ensure_ascii=False))
                                          for fid, messages in requests.items()}
            if limit:
                targets = targets[:limit]
            if meta_path.exists():
                if not resume:
                    raise FileExistsError(f"Results already exist: {out}; use --resume or a new directory")
                previous = json.loads(meta_path.read_text(encoding="utf-8"))
                identity_fields = ("experiment_type", "model_config", "generation_config", "facility_split",
                                   "prompt_hash", "prompt_version", "prompt_builder_version", "selected_example_ids",
                                   "dataset_hashes", "request_hashes")
                changed = [key for key in identity_fields if previous.get(key) != metadata[key]]
                if previous["model"]["model_id"] != meta["model_id"]:
                    changed.append("observed model")
                if changed:
                    raise ValueError(f"Cannot resume: {', '.join(changed)} differs or is unavailable. Use a new output directory.")
                metadata["experiment_id"] = previous["experiment_id"]
                if pred.exists():
                    for record in resume_records(pred, metadata["experiment_id"]):
                        if record.get("inference_status") == "success":
                            done.add(record["facility_id"])
                targets = [facility for facility in targets if facility.id not in done]
            else:
                if pred.exists() or fail.exists():
                    raise ValueError("Cannot identify existing records without metadata. Use a new output directory.")
                with meta_path.open("x", encoding="utf-8") as stream:
                    json.dump(metadata, stream, indent=2)
            for facility in targets:
                started=time.perf_counter(); raw=None
                try:
                    demonstrated_here = sorted(x.threat_id for x in selected if x.facility_id == facility.id)
                    messages = requests[facility.id]
                    raw,usage=provider.generate(messages,generation)
                    parsed=parse_response(raw,facility_id=facility.id,model_id=meta.get("model_id",model_cfg["model"]["id"]),model_version=meta.get("revision"),usage={k:v for k,v in usage.items() if k!="gpu_metrics"},latency_ms=(time.perf_counter()-started)*1000,generation_settings=generation.model_dump(),gpu_metrics=usage.get("gpu_metrics",{}))
                    facility_threats=threats_by_fac.get(facility.id,[])
                    facility_labels=labels_by_facility.get(facility.id,[])
                    semantic_validation=validate_prediction_semantics(facility,facility_threats,parsed)
                    seed_label_comparison=compare_authored_labels(facility_threats,facility_labels,parsed)
                    record={"experiment_id":metadata["experiment_id"],"experiment_type":cfg["experiment_type"],"facility_id":facility.id,"model_id":parsed.model_id,"model_revision":parsed.model_version,"prompt_version":prompt_version,"prompt_builder_version":builder_version,"prompt_hash":prompt_hash,"generation_config":generation.model_dump(),"facility_split":split_name,"raw_response":raw,"parsed_response":parsed.model_dump(mode="json"),"structured_output_valid":True,"semantic_validation":semantic_validation,"seed_label_comparison":seed_label_comparison,"prompt_tokens":parsed.usage.prompt_tokens,"generated_tokens":parsed.usage.generated_tokens,"latency_ms":parsed.latency_ms,"inference_status":"success","timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),"selected_example_ids":[x.id for x in selected],"example_selector_seed":selector_seed if selected else None,"number_of_examples":len(selected),"exclude_from_scoring_threat_ids":demonstrated_here}
                    append(pred,record)
                except Exception as exc:
                    append(fail,{"experiment_id":metadata["experiment_id"],"experiment_type":cfg["experiment_type"],"facility_id":facility.id,"raw_response":raw,"inference_status":"failed","error":repr(exc),"timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat()})
        finally: provider.unload_model()
    return out
def read_rows(path,model): return [model.model_validate_json(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]
def main():
    p=argparse.ArgumentParser(); p.add_argument("--config",required=True); p.add_argument("--limit",type=int); p.add_argument("--resume",action="store_true"); p.add_argument("--seed",type=int); p.add_argument("--output-dir"); p.add_argument("--mock",action="store_true"); p.add_argument("--split",choices=["train","dev","test"],help="Override facility_split, e.g. validate prompt changes on train/dev"); p.add_argument("--model-config",help="Override the experiment's model_config, e.g. configs/model_foundation_sec.yaml"); p.add_argument("--temperature",type=float,help="Override generation temperature (0 = greedy)"); p.add_argument("--max-new-tokens",type=int,help="Override generation max_new_tokens"); p.add_argument("--sampling-seed",type=int,help="Override the generation (sampling) seed only; --seed also changes few-shot example selection"); a=p.parse_args(); print(run(a.config,a.limit,a.resume,a.seed,a.output_dir,a.mock,a.split,a.model_config,a.temperature,a.max_new_tokens,a.sampling_seed))
if __name__=="__main__": main()

