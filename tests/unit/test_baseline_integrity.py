"""Regression checks for the settings and identities published with baseline results."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

from src.experiments.baseline_runner import run
from src.models.base import GenerationConfig
from src.models.providers.openrouter import OpenRouterProvider


class BaselineIntegrityTests(unittest.TestCase):
    def test_provider_sends_effective_sampling_settings(self):
        provider = OpenRouterProvider({"model": {"id": "test"}})
        for seed in (999, None):
            reply = BytesIO(b'{"choices":[{"message":{"content":"ok"}}]}')
            with patch.dict(os.environ, OPENROUTER_API_KEY="fixture"), patch(
                "urllib.request.urlopen", return_value=reply
            ) as send:
                provider.generate([], GenerationConfig(seed=seed, top_p=0.25, repetition_penalty=1.2))
            payload = json.loads(send.call_args.args[0].data)
            self.assertEqual(payload.get("seed"), seed)
            self.assertEqual("seed" in payload, seed is not None)
            self.assertEqual((payload["top_p"], payload["repetition_penalty"]), (0.25, 1.2))

    def test_resume_and_export_preserve_run_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            config = "configs/experiments/zero_shot.yaml"
            run(config, output_dir=out, mock=True, limit=1)
            path = out / "predictions.jsonl"
            first = path.read_bytes()
            with self.assertRaisesRegex(ValueError, "generation_config"):
                run(config, output_dir=out, mock=True, resume=True, sampling_seed=999)
            self.assertEqual(path.read_bytes(), first)
            run(config, output_dir=out, mock=True, limit=2, resume=True)
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            meta = json.loads((out / "metadata.json").read_text())
            self.assertEqual(len(rows), 2)
            self.assertEqual(len({r["facility_id"] for r in rows}), 2)
            self.assertEqual({r["experiment_id"] for r in rows}, {meta["experiment_id"]})
            exported = out / "verified.jsonl"
            subprocess.run([sys.executable, "scripts/verify_model_predictions.py", tmp,
                            "--output", str(exported)], check=True, capture_output=True)
            self.assertEqual({json.loads(line)["model"] for line in exported.read_text().splitlines()}, {"mock"})
