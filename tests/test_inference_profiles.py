"""No model downloads, GPU, live services or analyst case databases required."""

import asyncio
from dataclasses import replace
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.contracts import WorkflowConfig
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.serving.providers import Profile, create_client, load_profile
from noxalyt.serving.telemetry import parse_metrics
from noxalyt.slm.benchmark import run_benchmark
from noxalyt.slm.investigate import InvestigationError, TEMPLATE, PROMPT_VERSION
from noxalyt.state.store import SqliteStateStore


PROFILE = Profile("vllm", "phi", served_model="local-test")
PACKET = {"events": [{"kind": "web_access_denied", "evidence_id": "a"},
                     {"kind": "web_session_created", "evidence_id": "b"}],
          "unavailable_evidence_count": 0}
DECISION = {"claims": [{"kind": "web_access_denied", "text": "Private test prose", "evidence_ids": ["a"]}],
            "verdict": "review", "risk": "medium", "limitations": []}


class LocalServer:
    def __init__(self, content=None, finish="stop", count=400):
        self.content = content or json.dumps(DECISION)
        self.finish, self.count = finish, count
        self.calls = {}

    def read(self, path, payload, deadline, consume):
        self.calls[path] = payload
        meta = {"/v1/models": {"data": [{"id": "local-test", "max_model_len": 4096}]},
                "/version": {"version": "0.20.0"}, "/tokenize": {"count": self.count}}
        if path in meta:
            return consume(io.BytesIO(json.dumps(meta[path]).encode()))
        assert path == "/v1/chat/completions"
        frames = [{"choices": [{"index": 0, "delta": {"content": part}}]}
                  for part in [self.content[:5], self.content[5:]]]
        frames += [{"choices": [{"index": 0, "delta": {}, "finish_reason": self.finish}]},
                   {"choices": [], "usage": {"prompt_tokens": self.count, "completion_tokens": 40}}]
        body = "".join("data: " + json.dumps(frame) + "\n\n" for frame in frames)
        return consume(io.BytesIO((body + "data: [DONE]\n\n").encode()))


class ProfileTests(unittest.TestCase):
    def test_token_budget_and_stream(self):
        client = create_client(PROFILE)
        server = LocalServer()
        with patch.object(client.backend, "_read", server.read):
            result = asyncio.run(client.ainvestigate("phi", PACKET))
        metrics = result["metrics"]
        self.assertEqual(metrics["uncited_kinds"], 1)
        self.assertEqual(metrics["runtime_backend"], "vllm")
        self.assertEqual(metrics["output_tokens"], 40)
        self.assertGreaterEqual(metrics["first_visible_token_s"], 0)
        payload = server.calls["/v1/chat/completions"]
        self.assertEqual(payload["messages"], server.calls["/tokenize"]["messages"])
        self.assertEqual(payload["messages"][0]["content"], TEMPLATE)
        self.assertTrue(payload["response_format"]["json_schema"]["strict"])
        self.assertNotIn("Private test prose", json.dumps(metrics))
        self.assertEqual(result["decision"]["next_step"], "request_analyst_review")

    def test_fail_closed(self):
        client = create_client(PROFILE)
        for server, expected in [
            (LocalServer(count=3600), "context_budget"),
            (LocalServer(finish="length"), "truncated_json"),
            (LocalServer(content="{"), "invalid_json"),
            (LocalServer(content=json.dumps(DECISION).replace('"a"', '"b"')), "schema_validation"),
            (LocalServer(content=json.dumps(DECISION).replace('"a"', '"invented"')), "schema_validation"),
        ]:
            with self.subTest(expected=expected), patch.object(client.backend, "_read", server.read):
                with self.assertRaises(InvestigationError) as error:
                    client.investigate("phi", PACKET)
                metrics = error.exception.metrics
                self.assertEqual(metrics["failure_reason"], expected)
                if expected == "context_budget":
                    self.assertNotIn("/v1/chat/completions", server.calls)
                else:
                    self.assertEqual(metrics["output_tokens"], 40)
        with patch.object(client.backend, "_read", side_effect=TimeoutError("secret")):
            with self.assertRaises(InvestigationError) as error:
                client.investigate("phi", PACKET)
            self.assertNotIn("secret", str(error.exception))
            self.assertEqual(error.exception.metrics["failure_reason"], "timeout")
            self.assertEqual(client.investigate("phi", dict(PACKET, events=[]))["metrics"]["source"],
                             "evidence_guard")

    def test_profile_pinning(self):
        with self.assertRaises(ValueError):
            Profile("vllm", "mist")
        for profile in (replace(PROFILE, served_model="other"), replace(PROFILE, context=3072)):
            client = create_client(profile)
            with self.assertRaises(ValueError):
                client.config("mist")
            with patch.object(client.backend, "_read", LocalServer().read):
                with self.assertRaises(InvestigationError):
                    client.investigate("phi", PACKET)

    def test_workflow_redaction_and_resume(self):
        client = create_client(PROFILE)
        config = WorkflowConfig("phi", PROMPT_VERSION, "none", "single", client.config("phi").serving_config_id)
        with tempfile.TemporaryDirectory() as d:
            store = SqliteStateStore(Path(d) / "db")
            runner = StatefulWorkflowRunner(store, inference=client, stop_after_node="investigation",
                    evidence_search_provider=lambda _: dict(PACKET, projection="safe-evidence-v1"))
            retrieval = FakeRetrievalService()
            with patch.object(client.backend, "_read", side_effect=LocalServer().read) as calls:
                result = runner.run("one", config, {"alert": {"evidence_ids": ["a", "b"]}}, retrieval)
                self.assertEqual(result.status, "paused")
                self.assertEqual(calls.call_count, 4)
                state = store.get_latest_checkpoint(result.run_id)["state"]
                self.assertNotIn("Private test prose", json.dumps(state))
                self.assertIn("web_session_created", json.dumps(state["observed_facts"]))
                self.assertIn("omitted", str(state["limitations"]))
                resumed = runner.resume(result.run_id, {"alert": {"evidence_ids": ["a", "b"]}}, retrieval)
                self.assertEqual(resumed.status, "completed")
                self.assertEqual(calls.call_count, 4)

    def test_concurrent_benchmark(self):
        pilot = ROOT / "experiments/cases/slm-pilot"
        with tempfile.TemporaryDirectory() as d:
            profile = Profile("fake", "phi", context=3072)
            report = run_benchmark(pilot/"manifest.json", pilot/"labels.json", Path(d), ["phi"],
                                   create_client(profile), concurrency=2)
            self.assertEqual(report["models"]["phi"]["batch"]["concurrency"], 2)
            self.assertEqual(report["serving_configs"]["phi"]["runtime_backend"], "fake")
            rows = (Path(d)/"results.jsonl").read_text().splitlines()
            self.assertEqual(len(rows), 5)
            self.assertTrue(all(json.loads(r)["metrics"]["runtime_backend"] == "fake" for r in rows))

    def test_metrics_allowlist(self):
        values = parse_metrics('vllm:num_requests_running{engine="0"} 2\nvllm:private 44\n')
        self.assertEqual(values, {"num_requests_running": 2})

    def test_preflight_only(self):
        server = LocalServer(count=4010)
        with patch("noxalyt.serving.vllm.VLLMClient._read", server.read):
            result = create_client(PROFILE).backend.preflight(PACKET)
        self.assertFalse(result["context_fits"])
        self.assertEqual(result["required_context"], 4522)
        self.assertNotIn("/v1/chat/completions", server.calls)

    def test_matched_4096_profiles(self):
        profiles = ROOT / "experiments/inference/profiles"
        ollama = load_profile(profiles / "mist-ollama-4096.json")
        vllm = load_profile(profiles / "mist-vllm-4096.json")
        for profile in (ollama, vllm):
            self.assertEqual(profile.alias, "mist")
            self.assertEqual(profile.context, 4096)
            self.assertEqual(profile.output_tokens, 512)
            self.assertEqual(profile.timeout, 120)
            self.assertEqual(profile.quantization, "Q4_K_M")
            self.assertIsNone(profile.first_token_timeout)
        self.assertEqual(ollama.artifact_sha256, vllm.artifact_sha256)
        self.assertEqual(vllm.max_num_seqs, 1)
        self.assertEqual(vllm.max_num_batched_tokens, 512)
        self.assertEqual(vllm.gpu_memory_utilization, 0.96)
        self.assertTrue(vllm.enforce_eager)

    def test_qwen3_base_vllm_profile_matches_mist_protocol(self):
        profiles = ROOT / "experiments/inference/profiles"
        mist = load_profile(profiles / "mist-vllm-4096.json")
        base = load_profile(profiles / "qwen3-base-vllm-4096.json")
        self.assertEqual(base.provider, "vllm")
        self.assertEqual(base.alias, "qwen3-base")
        self.assertEqual(base.served_model, "qwen3-8b-base")
        self.assertEqual(base.quantization, "Q4_K_M")
        self.assertEqual(
            base.artifact_sha256,
            "5ff977770694e6792210e48575461859f0fe99f8e349cdefba0a8f670b5d02c7",
        )
        for field in (
            "context", "output_tokens", "timeout", "max_num_seqs",
            "max_num_batched_tokens", "gpu_memory_utilization", "enforce_eager",
        ):
            with self.subTest(field=field):
                self.assertEqual(getattr(base, field), getattr(mist, field))
        client = create_client(base)
        config = client.config("qwen3-base")
        self.assertEqual(config.model_config.model_config_id, "model:qwen3-base:v1")
        self.assertEqual(config.model_config.family, "Qwen3-8B-Base")
        self.assertEqual(config.runtime_backend, "vllm")
        self.assertNotIn(base.served_model, json.dumps(client.describe("qwen3-base")))

    def test_declared_settings_are_versioned_and_private(self):
        client = create_client(PROFILE)
        changed = create_client(replace(PROFILE, enable_prefix_caching=True))
        self.assertNotEqual(client.describe("phi")["serving_config_id"],
                            changed.describe("phi")["serving_config_id"])
        self.assertNotIn(PROFILE.served_model, json.dumps(client.describe("phi")))
        for field, value in (("port", True), ("context", 512), ("timeout", -1),
                             ("max_num_seqs", 0), ("enable_prefix_caching", "no")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                replace(PROFILE, **{field: value})

    def test_failed_inference_keeps_verified_facts(self):
        client = create_client(PROFILE)
        config = WorkflowConfig("phi", PROMPT_VERSION, "none", "single", client.config("phi").serving_config_id)
        case = {"alert": {"evidence_ids": ["a", "b"]}}
        with tempfile.TemporaryDirectory() as d:
            store = SqliteStateStore(Path(d) / "db")
            runner = StatefulWorkflowRunner(store, inference=client, stop_after_node="investigation",
                    evidence_search_provider=lambda _: dict(PACKET, projection="safe-evidence-v1"))
            with patch.object(client.backend, "_read", side_effect=TimeoutError("private runtime detail")):
                result = runner.run("one", config, case, FakeRetrievalService())
            self.assertEqual(result.status, "paused")
            self.assertIn("web_access_denied", str(result.findings))
            self.assertNotIn("private runtime detail", str(result))
            self.assertIn("Verified facts retained", str(result.limitations))
            other = StatefulWorkflowRunner(store, inference=create_client(replace(PROFILE, context=3072)))
            with self.assertRaises(ValueError):
                other.resume(result.run_id, case, FakeRetrievalService())

    def test_first_token_timeout_stops_remaining_pilot_calls(self):
        client = create_client(replace(PROFILE, first_token_timeout=45))
        server = LocalServer()
        def stall(path, payload, deadline, consume):
            if path == "/v1/chat/completions":
                raise TimeoutError
            return server.read(path, payload, deadline, consume)

        pilot = ROOT / "experiments/cases/slm-pilot"
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            client.backend, "_read", side_effect=stall
        ) as calls, patch("noxalyt.serving.telemetry.scrape", return_value={}):
            report = run_benchmark(pilot/"manifest.json", pilot/"labels.json", Path(tmp), ["phi"], client)
            summary = report["models"]["phi"]
            self.assertEqual(summary["failure_reasons"], {"first_token_timeout": 1, "skipped_stalled_engine": 4})
            self.assertEqual(calls.call_count, 4)
            self.assertEqual(summary["batch"]["skipped_stalled_engine"], 4)

    def test_deadline_changes_after_content(self):
        client = create_client(replace(PROFILE, first_token_timeout=45))
        server = LocalServer()
        timers = []
        def read(path, payload, deadline, consume):
            if path == "/v1/chat/completions":
                return server.read(path, payload, deadline, lambda response: consume(response, timers.append))
            return server.read(path, payload, deadline, consume)
        with patch.object(client.backend, "_read", read):
            client.investigate("phi", PACKET)
        self.assertEqual(timers[0], False)
        self.assertTrue(all(timers[1:]))
