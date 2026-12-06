"""The live service analyses submitted facilities and checks the model against predicates."""
import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from src.serving.analysis_service import Analyser, create_app
from src.testbed.research import Facility, read_jsonl

ROOT = Path(__file__).resolve().parents[2]


class AlwaysNotApplicable:
    """Stands in for an LLM that misses every threat."""
    def load_model(self): pass
    def get_model_metadata(self): return {"model_id": "stub", "revision": None}
    def generate(self, messages, generation_config):
        ids = json.loads(messages[-1]["content"])["expected_threat_ids"]
        findings = [{"threat_id": t, "explanation": "stub", "classification": "NOT_APPLICABLE", "evidence_refs": []} for t in ids]
        return json.dumps({"findings": findings}), {}


@pytest.fixture(scope="module")
def client():
    analyser = Analyser("configs/experiments/few_shot.yaml", mock=True)
    analyser.provider = AlwaysNotApplicable()
    return TestClient(create_app(analyser, token="t")), analyser


@pytest.fixture(scope="module", autouse=True)
def in_root():
    import os
    previous = os.getcwd(); os.chdir(ROOT); yield; os.chdir(previous)


def _facility(fid="FAC-CAMPUS-01"):
    return next(f for f in read_jsonl(ROOT / "datasets/d1_facilities.jsonl", Facility) if f.id == fid)


def test_requires_token(client):
    http, _ = client
    assert http.post("/analyses", json={"facility": _facility().model_dump(mode="json")}).status_code == 401


def test_unseen_facility_is_analysed_and_a_new_gap_is_flagged(client):
    http, _ = client
    facility = _facility().model_dump(mode="json")
    facility["id"] = "FAC-LIVE-01"
    # Simulate the testbed observing storage exposed publicly: TH-005's unsafe condition now holds.
    facility["facts"]["network.storage_public"] = {"status": "PRESENT", "value": True, "origin": "local_test",
                                                   "evidence": ["testbed:minio-public-binding"]}
    auth = {"Authorization": "Bearer t"}
    job = http.post("/analyses", json={"facility": facility}, headers=auth)
    assert job.status_code == 202
    for _ in range(100):
        state = http.get(f"/analyses/{job.json()['job_id']}", headers=auth).json()
        if state["status"] != "running": break
        time.sleep(0.05)
    assert state["status"] == "done", state
    body = state["result"]
    assert body["facility_id"] == "FAC-LIVE-01" and len(body["assessments"]) == 13
    th005 = next(a for a in body["assessments"] if a["threat_id"] == "TH-005")
    assert th005["model_classification"] == "NOT_APPLICABLE" and th005["verifier_classification"] == "APPLICABLE"
    assert not th005["agrees"] and body["disagreements"] >= 1


def test_training_facility_cannot_be_its_own_example(client):
    http, analyser = client
    example_facility = analyser.examples[0][1].model_dump(mode="json")
    response = http.post("/analyses", json={"facility": example_facility}, headers={"Authorization": "Bearer t"})
    assert response.status_code == 422
