"""Lazy local Transformers provider. Never downloads unless explicitly configured."""
from __future__ import annotations
import time
from typing import Any
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from src.models.base import GenerationConfig

class LocalHuggingFaceProvider:
    def __init__(self, config: dict[str,Any]):
        self.config=config; self.model=None; self.tokenizer=None; self.loaded_at=None
        self.model_cfg=config["model"]; self.hardware=config["hardware"]
    def load_model(self):
        if self.model is not None: return
        mid=self.model_cfg["id"]; rev=self.model_cfg.get("revision")
        kwargs={"local_files_only":self.model_cfg.get("local_files_only",True),"trust_remote_code":self.model_cfg.get("trust_remote_code",False)}
        if rev: kwargs["revision"]=rev
        try:
            self.tokenizer=AutoTokenizer.from_pretrained(mid,**kwargs)
            dtype=self.hardware.get("torch_dtype","auto")
            dtype_map={"float16":torch.float16,"bfloat16":torch.bfloat16,"auto":"auto"}
            model_kwargs={"device_map":self.hardware.get("device_map","auto"),"torch_dtype":dtype_map[dtype],**kwargs}
            if self.hardware.get("quantization")=="4bit":
                model_kwargs["quantization_config"]=BitsAndBytesConfig(load_in_4bit=True,bnb_4bit_quant_type="nf4",bnb_4bit_use_double_quant=self.hardware.get("double_quant",True),bnb_4bit_compute_dtype=dtype_map.get(self.hardware.get("compute_dtype","bfloat16"),torch.bfloat16))
            self.model=AutoModelForCausalLM.from_pretrained(mid,**model_kwargs); self.loaded_at=time.time()
        except Exception as exc:
            self.unload_model()
            if "not found" in str(exc).lower() or "local entry" in str(exc).lower():
                raise RuntimeError(f"Model {mid} is not available in the local cache. Download it explicitly before inference.") from exc
            raise RuntimeError(f"Could not load {mid}; check revision, GPU memory and optional dependencies: {exc}") from exc
    def generate(self,messages,generation_config:GenerationConfig):
        self.load_model(); assert self.tokenizer is not None and self.model is not None
        if torch.cuda.is_available(): torch.cuda.reset_peak_memory_stats()
        if hasattr(self.tokenizer,"apply_chat_template") and self.tokenizer.chat_template:
            encoded=self.tokenizer.apply_chat_template(messages,tokenize=True,add_generation_prompt=True,return_tensors="pt",return_dict=True)
        else:
            prompt="\n\n".join(f"{m['role'].upper()}: {m['content']}" for m in messages)+"\n\nASSISTANT:"
            encoded=self.tokenizer(prompt,return_tensors="pt")
        input_device=self.model.get_input_embeddings().weight.device
        encoded={k:v.to(input_device) for k,v in encoded.items()}
        prompt_tokens=int(encoded["input_ids"].shape[-1]); gen=generation_config
        if gen.seed is not None: torch.manual_seed(gen.seed); torch.cuda.manual_seed_all(gen.seed) if torch.cuda.is_available() else None
        kwargs={"max_new_tokens":gen.max_new_tokens,"repetition_penalty":gen.repetition_penalty,"pad_token_id":self.tokenizer.eos_token_id}
        if gen.temperature==0: kwargs["do_sample"]=False
        else: kwargs.update(do_sample=True,temperature=gen.temperature,top_p=gen.top_p)
        start=time.perf_counter()
        with torch.inference_mode(): output=self.model.generate(**encoded,**kwargs)
        elapsed=(time.perf_counter()-start)*1000
        # Detach generated token tensor before moving it off the accelerator.
        generated=output[0,prompt_tokens:].detach().to("cpu")
        raw=self.tokenizer.decode(generated,skip_special_tokens=True)
        metrics={"gpu_name":torch.cuda.get_device_name(0) if torch.cuda.is_available() else None,"allocated_bytes":torch.cuda.memory_allocated() if torch.cuda.is_available() else None,"reserved_bytes":torch.cuda.memory_reserved() if torch.cuda.is_available() else None,"peak_bytes":torch.cuda.max_memory_allocated() if torch.cuda.is_available() else None,"inference_ms":elapsed}
        return raw,{"prompt_tokens":prompt_tokens,"generated_tokens":int(generated.numel()),"gpu_metrics":metrics}
    def unload_model(self):
        self.model=None; self.tokenizer=None
        if torch.cuda.is_available(): torch.cuda.empty_cache()
    def get_model_metadata(self): return {"model_id":self.model_cfg["id"],"revision":self.model_cfg.get("revision"),"loaded":self.model is not None,"load_seconds":time.time()-self.loaded_at if self.loaded_at else None}
