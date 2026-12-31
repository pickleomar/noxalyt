import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.serving import (
    MODEL_CONFIGS,
    PROMPT_CONFIGS,
    PROMPT_TEMPLATE_SHA256,
    SERVING_CONFIGS,
    SERVING_REGISTRY_VERSION,
    VersionedServingAdapter,
    serving_config_for,
    serving_metadata_for,
)
from noxalyt.serving.registry import get_prompt_config, resolve_model_config
from noxalyt.slm.benchmark import run_benchmark
from noxalyt.slm.investigate import (
    MODELS,
    PROMPT_VERSION,
    TEMPLATE,
    InferenceSettings,
    InvestigationError,
    OllamaClient,
    validate_decision,
)


class ServingTests(unittest.TestCase):
    def test_registry_covers_aliases_and_uses_versioned_ids(self):
        self.assertEqual(set(MODEL_CONFIGS), set(MODELS))
        for alias in ("mist", "qwen3-base", "qwen-modified", "qwen", "phi", "qwen-small"):
            with self.subTest(alias=alias):
                config = MODEL_CONFIGS[alias]
                self.assertEqual(config.model, MODELS[alias][0])
                self.assertEqual(config.expected_digest_prefix, MODELS[alias][1])
                self.assertEqual(config.model_config_id, f"model:{alias}:v1")
                self.assertEqual(resolve_model_config(config.model), config)
                serving = SERVING_CONFIGS[alias]
                self.assertTrue(serving.serving_config_id.startswith("serving:ollama:"))
                self.assertIn(alias, serving.serving_config_id)
                self.assertIn(PROMPT_VERSION, serving.serving_config_id)
                self.assertTrue(serving.serving_config_id.endswith(":v1"))
        self.assertEqual(get_prompt_config().prompt_config_id, f"prompt:{PROMPT_VERSION}")
        self.assertEqual(PROMPT_TEMPLATE_SHA256, hashlib.sha256(TEMPLATE.encode()).hexdigest())
        with self.assertRaises(KeyError):
            resolve_model_config("unknown-alias")
        with self.assertRaises(ValueError):
            get_prompt_config("unknown-prompt-v0")

    def test_serving_config_records_limits_and_compact_metadata(self):
        default = serving_config_for("mist")
        smaller = serving_config_for("mist", InferenceSettings(context=2048, output_tokens=512))
        self.assertNotEqual(default.serving_config_id, smaller.serving_config_id)
        self.assertIn("ctx2048:out512", smaller.serving_config_id)
        metadata = smaller.metadata()
        self.assertEqual(metadata["serving_registry_version"], SERVING_REGISTRY_VERSION)
        self.assertEqual(metadata["model_config_id"], "model:mist:v1")
        self.assertEqual(metadata["prompt_config_id"], f"prompt:{PROMPT_VERSION}")
        self.assertEqual(metadata["prompt_template_sha256"], PROMPT_TEMPLATE_SHA256)
        self.assertEqual(metadata["runtime_backend"], "ollama")
        self.assertEqual(smaller.report()["settings"]["num_ctx"], 2048)
        self.assertEqual(smaller.report()["settings"]["num_predict"], 512)
        self.assertNotIn(TEMPLATE, json.dumps(metadata))
        self.assertEqual(serving_metadata_for("qwen")["model_alias"], "qwen")

    def test_ollama_success_records_model_runtime_prompt_and_serving_metadata(self):
        packet = {"events": [{"evidence_id": "evt_1", "kind": "ssh_login_failure"}],
                  "unavailable_evidence_count": 0}
        client = OllamaClient(InferenceSettings(context=2048, output_tokens=64))
        model, prefix = MODELS["mist"]
        digest = prefix + "0" * (64 - len(prefix))
        decision = {
            "verdict": "review", "risk": "medium",
            "claims": [{"kind": "ssh_login_failure", "text": "Recorded failure.",
                        "evidence_ids": ["evt_1"]}],
            "limitations": [],
        }

        def metadata(path):
            if path == "/api/tags":
                return {"models": [{"name": model, "digest": "sha256:" + digest,
                                    "details": {"quantization_level": "Q4_K_M"}}]}
            if path == "/api/version":
                return {"version": "test-runtime"}
            return {"models": []}

        class Connection:
            def close(self):
                pass

        class Response:
            def __init__(self):
                self.lines = iter([
                    json.dumps({"message": {"content": json.dumps(decision)}}).encode() + b"\n",
                    json.dumps({"done": True, "done_reason": "stop", "eval_count": 12,
                                "prompt_eval_count": 20, "eval_duration": 1_000_000_000,
                                "load_duration": 5}).encode() + b"\n",
                ])

            def readline(self, limit):
                return next(self.lines, b"")

        with patch.object(client, "metadata", side_effect=metadata), patch.object(
            client, "_request", return_value=(Connection(), Response())
        ):
            result = client.investigate("mist", packet)
        self.assertEqual(result["decision"]["verdict"], "review")
        metrics = result["metrics"]
        self.assertEqual(metrics["model_alias"], "mist")
        self.assertEqual(metrics["model_config_id"], "model:mist:v1")
        self.assertEqual(metrics["prompt_config_id"], f"prompt:{PROMPT_VERSION}")
        self.assertEqual(metrics["serving_config_id"], serving_config_for(
            "mist", InferenceSettings(context=2048, output_tokens=64)).serving_config_id)
        self.assertEqual(metrics["runtime_backend"], "ollama")
        self.assertEqual(metrics["model_digest"], digest)
        self.assertEqual(metrics["quantization"], "Q4_K_M")
        self.assertEqual(metrics["runtime"], "test-runtime")
        self.assertEqual(metrics["runtime_details"]["backend"], "ollama")
        self.assertEqual(metrics["runtime_details"]["server_version"], "test-runtime")
        self.assertEqual(metrics["runtime_details"]["port"], 11434)
        self.assertFalse(metrics["runtime_details"]["model_loaded_before"])
        self.assertEqual(metrics["prompt_version"], PROMPT_VERSION)
        self.assertEqual(metrics["settings"]["num_ctx"], 2048)
        self.assertEqual(metrics["settings"]["num_predict"], 64)
        self.assertEqual(metrics["tokens_per_second"], 12.0)
        self.assertNotIn("Recorded failure.", json.dumps(metrics))

    def test_ollama_guard_and_failure_paths_keep_versioned_metadata(self):
        empty = {"events": [], "unavailable_evidence_count": 1}
        client = OllamaClient()
        with patch.object(client, "metadata", side_effect=AssertionError("unexpected model request")):
            output = client.investigate("qwen", empty)
        metrics = output["metrics"]
        self.assertEqual(metrics["source"], "evidence_guard")
        self.assertEqual(metrics["model_alias"], "qwen")
        self.assertEqual(metrics["model_config_id"], "model:qwen:v1")
        self.assertEqual(metrics["serving_config_id"], SERVING_CONFIGS["qwen"].serving_config_id)
        self.assertIsNone(metrics["model_digest"])
        self.assertIsNone(metrics["quantization"])
        self.assertIsNone(metrics["runtime"])
        self.assertEqual(metrics["prompt_version"], PROMPT_VERSION)

        packet = {"events": [{"evidence_id": "evt_1", "kind": "ssh_login_failure"}],
                  "unavailable_evidence_count": 0}
        with patch.object(client, "metadata", side_effect=lambda path: {"models": []}):
            with self.assertRaises(InvestigationError) as missing:
                client.investigate("phi", packet)
        self.assertEqual(missing.exception.metrics["model_alias"], "phi")
        self.assertEqual(missing.exception.metrics["model_config_id"], "model:phi:v1")
        self.assertEqual(missing.exception.metrics["serving_config_id"], SERVING_CONFIGS["phi"].serving_config_id)
        self.assertIsNone(missing.exception.metrics["model_digest"])

        model, _ = MODELS["mist"]
        wrong_digest = "0" * 64
        with patch.object(client, "metadata", side_effect=lambda path: {"models": [{
                "name": model, "digest": "sha256:" + wrong_digest,
                "details": {"quantization_level": "Q4_K_M"}}]} if path == "/api/tags" else {}):
            with self.assertRaises(InvestigationError) as mismatch:
                client.investigate("mist", packet)
        self.assertEqual(mismatch.exception.metrics["model_digest"], wrong_digest)
        self.assertEqual(mismatch.exception.metrics["quantization"], "Q4_K_M")
        self.assertEqual(mismatch.exception.metrics["model_config_id"], "model:mist:v1")

    def test_versioned_adapter_enriches_backend_results_errors_and_tag_aliases(self):
        class Backend:
            def __init__(self, fail=False):
                self.calls = []
                self.fail = fail

            def investigate(self, model, packet):
                self.calls.append((model, packet))
                if self.fail:
                    raise InvestigationError("backend failed.", {"failure_reason": "runtime_down"})
                return {"decision": {"verdict": "routine"},
                        "metrics": {"source": "test-backend", "model": model,
                                    "elapsed_s": 0.25, "prompt_version": "legacy"}}

        backend = Backend()
        adapter = VersionedServingAdapter(backend)
        packet = {"events": [], "unavailable_evidence_count": 0}
        result = adapter.investigate(MODELS["qwen"][0], packet)
        self.assertEqual(backend.calls[0][0], "qwen")
        self.assertEqual(result["decision"], {"verdict": "routine"})
        metrics = result["metrics"]
        self.assertEqual(metrics["source"], "test-backend")
        self.assertEqual(metrics["elapsed_s"], 0.25)
        self.assertEqual(metrics["model_alias"], "qwen")
        self.assertEqual(metrics["model"], MODELS["qwen"][0])
        self.assertEqual(metrics["model_config_id"], "model:qwen:v1")
        self.assertEqual(metrics["prompt_version"], PROMPT_VERSION)
        self.assertEqual(metrics["serving_config_id"], SERVING_CONFIGS["qwen"].serving_config_id)

        failing = VersionedServingAdapter(Backend(fail=True))
        with self.assertRaises(InvestigationError) as caught:
            failing.investigate("phi", packet)
        self.assertEqual(caught.exception.metrics["failure_reason"], "runtime_down")
        self.assertEqual(caught.exception.metrics["model_alias"], "phi")
        self.assertEqual(caught.exception.metrics["model_config_id"], "model:phi:v1")

    def test_benchmark_records_serving_configs_and_per_row_metadata(self):
        class FakeClient:
            settings = InferenceSettings(context=2048, output_tokens=512)

            def investigate(self, model, packet):
                event = packet["events"][0]
                decision = validate_decision({
                    "verdict": "routine", "risk": "low",
                    "claims": [{"kind": event["kind"], "text": "Observed fact.",
                                "evidence_ids": [event["evidence_id"]]}],
                    "limitations": [],
                }, packet)
                return {"decision": decision,
                        "metrics": {"source": "fake", "elapsed_s": 0.01,
                                    "model_digest": "a" * 64, "quantization": "Q4_K_M",
                                    "runtime": "test-runtime", "prompt_version": PROMPT_VERSION}}

        pilot = ROOT / "experiments/cases/slm-pilot"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            report = run_benchmark(pilot / "manifest.json", pilot / "labels.json",
                                   output, ["qwen", "phi"], FakeClient())
            self.assertEqual(report["split"], "pilot")
            self.assertEqual(report["projection"], "default")
            self.assertEqual(report["inference_settings"], {"context": 2048, "output_tokens": 512})
            self.assertEqual(report["serving_registry_version"], SERVING_REGISTRY_VERSION)
            self.assertEqual(set(report["serving_configs"]), {"qwen", "phi"})
            self.assertEqual(report["serving_configs"]["qwen"]["model_config_id"], "model:qwen:v1")
            self.assertEqual(report["serving_configs"]["phi"]["prompt_config_id"], f"prompt:{PROMPT_VERSION}")
            self.assertIn("ctx2048:out512", report["serving_configs"]["qwen"]["serving_config_id"])
            self.assertEqual(report["models"]["qwen"]["serving_config"]["model_alias"], "qwen")
            rows = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
            self.assertEqual(len(rows), 10)
            for row in rows:
                self.assertEqual(row["metrics"]["model_alias"], row["model"])
                self.assertIn("serving_config_id", row["metrics"])
                self.assertEqual(row["metrics"]["prompt_version"], PROMPT_VERSION)

    def test_benchmark_failure_rows_keep_config_metadata_and_scoring_rules(self):
        class Unavailable:
            def investigate(self, model, packet):
                raise InvestigationError("Local service unavailable.")

        pilot = ROOT / "experiments/cases/slm-pilot"
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            report = run_benchmark(pilot / "manifest.json", pilot / "labels.json",
                                   output, ["mist"], Unavailable())
            self.assertEqual(report["models"]["mist"]["failures"], 5)
            self.assertEqual(report["serving_configs"]["mist"]["model_config_id"], "model:mist:v1")
            rows = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
            for row in rows:
                self.assertEqual(row["metrics"]["serving_config_id"], report["serving_configs"]["mist"]["serving_config_id"])
                self.assertIsNone(row["metrics"]["model_digest"])
                self.assertIsNone(row["metrics"]["quantization"])
                self.assertIsNone(row["metrics"]["runtime"])
                self.assertEqual(row["metrics"]["prompt_version"], PROMPT_VERSION)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = json.loads((pilot / "manifest.json").read_text())
            manifest["projection"] = "web-audit-v1"
            (root / "manifest.json").write_text(json.dumps(manifest))
            with self.assertRaises(ValueError):
                run_benchmark(root / "manifest.json", pilot / "labels.json",
                              root / "output", ["rules"], Unavailable())
