"""Loopback OpenAI-compatible transport for the frozen investigation contract."""

import hashlib
from http.client import HTTPConnection, HTTPException
import json
import re
import time

from noxalyt.slm.investigate import (
    InvestigationError, InvalidInvestigationResponse, TEMPLATE, schema, validate_decision,
)
from .registry import SEED, TEMPERATURE, THINK, serving_config_for


class VLLMClient:
    def __init__(self, profile):
        self.profile = profile
        self.settings = profile.settings

    def _read(self, path, payload, deadline, consume):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        first_deadline = deadline
        if path == "/v1/chat/completions" and self.profile.first_token_timeout:
            first_deadline = min(deadline, time.monotonic() + self.profile.first_token_timeout)
            remaining = min(remaining, self.profile.first_token_timeout)
        conn = HTTPConnection("127.0.0.1", self.settings.port, timeout=remaining)
        try:
            conn.request("GET" if payload is None else "POST", path,
                         body=None if payload is None else json.dumps(payload),
                         headers={"Content-Type": "application/json"})
            sock = conn.sock
            response = conn.getresponse()
            if response.status != 200:
                raise InvestigationError("Local vLLM request failed.",
                                         {"failure_reason": f"http_{response.status}"})
            if path == "/v1/chat/completions":
                def set_read_timeout(started):
                    left = (deadline if started else first_deadline) - time.monotonic()
                    if left <= 0:
                        raise TimeoutError
                    sock.settimeout(left)
                result = consume(response, set_read_timeout)
            else:
                result = consume(response)
            if time.monotonic() > deadline:
                raise TimeoutError
            return result
        finally:
            conn.close()

    def metadata(self, path, deadline, payload=None):
        return self._read(path, payload, deadline, lambda r: json.loads(r.read(2_000_000)))

    def investigate(self, alias, packet):
        config = serving_config_for(alias, profile=self.profile)
        t = time.monotonic()
        deadline = t + self.settings.timeout
        metrics = dict(config.metadata(), source="vllm", model_digest=None,
                       quantization=self.profile.quantization, runtime=None,
                       settings=config.report()["settings"],
                       unavailable_evidence_count=packet["unavailable_evidence_count"])
        try:
            if not packet["events"]:
                metrics["source"] = "evidence_guard"
                value = dict(verdict="insufficient_evidence", risk="unknown", claims=[],
                             limitations=["No verified observations available."])
            else:
                value = self._generate(packet, metrics, deadline)
            decision = validate_decision(value, packet)
            return dict(decision=decision, metrics=metrics)
        except InvestigationError as exc:
            metrics.update(exc.metrics)
            exc.metrics = metrics
            exc.metrics.setdefault("failure_reason", getattr(exc, "reason", None) or "runtime")
            raise
        except (HTTPException, OSError, ValueError, TypeError, AttributeError, KeyError,
                IndexError, RecursionError) as exc:
            if isinstance(exc, TimeoutError) and "inference_s" in metrics:
                if "first_visible_token_s" not in metrics:
                    metrics["failure_reason"] = "first_token_timeout"
                    raise InvestigationError(
                        "vLLM returned no visible output before the deadline. Check the engine queue and GPU.",
                        metrics) from None
                metrics["failure_reason"] = "stream_timeout"
                raise InvestigationError("vLLM stopped responding during generation.", metrics) from None
            if isinstance(exc, ConnectionRefusedError):
                metrics["failure_reason"] = "connection_refused"
                raise InvestigationError("No vLLM service is listening on the configured port.", metrics) from None
            metrics["failure_reason"] = "timeout" if isinstance(exc, TimeoutError) else "transport_or_protocol"
            raise InvestigationError("Local vLLM response unavailable or invalid.", metrics) from None
        finally:
            metrics["elapsed_s"] = time.monotonic() - t

    def preflight(self, packet):
        """Measure the formatted prompt on the serving tokenizer without generation."""
        metrics = {}
        self._prepare(packet, metrics, time.monotonic() + self.settings.timeout)
        return metrics

    def _prepare(self, packet, metrics, deadline):
        profile = self.profile
        model = profile.served_model
        rows = self.metadata("/v1/models", deadline)["data"]
        served = next((row for row in rows if row["id"] == model), None)
        if served is None:
            raise InvestigationError("Configured model is unavailable.", {"failure_reason": "model_mismatch"})
        if served["max_model_len"] != profile.context:
            raise InvestigationError("Server context differs from profile.", {"failure_reason": "context_mismatch"})
        runtime = self.metadata("/version", deadline)["version"]
        if not re.fullmatch(r'[0-9][a-zA-Z0-9_.+-]{0,63}', runtime):
            raise ValueError
        metrics["runtime"] = runtime
        prompt = json.dumps(packet, ensure_ascii=True, sort_keys=True)
        metrics["input_sha256"] = hashlib.sha256(prompt.encode()).hexdigest()
        chat = dict(model=model, messages=[dict(role="system", content=TEMPLATE),
                                           dict(role="user", content=prompt)],
                    chat_template_kwargs={"enable_thinking": THINK})
        count = self.metadata("/tokenize", deadline, chat)["count"]
        if type(count) is not int or count < 1:
            raise ValueError
        metrics["prompt_budget_tokens"] = count
        metrics["required_context"] = count + profile.output_tokens
        metrics["context_fits"] = metrics["required_context"] <= profile.context
        return chat

    def _generate(self, packet, metrics, deadline):
        profile = self.profile
        chat = self._prepare(packet, metrics, deadline)
        if not metrics["context_fits"]:
            raise InvestigationError("Investigation exceeds context budget.", {"failure_reason": "context_budget"})
        payload = dict(chat, stream=True, stream_options={"include_usage": True},
                       max_tokens=profile.output_tokens, seed=SEED, temperature=TEMPERATURE,
                       response_format={"type": "json_schema", "json_schema": {
                           "name": "investigation", "strict": True, "schema": schema(packet)}})
        started = time.monotonic()
        try:
            return self._read("/v1/chat/completions", payload, deadline,
                              lambda r, timer=None: self._stream(r, metrics, started, deadline, timer))
        finally:
            metrics["inference_s"] = time.monotonic() - started
            if metrics.get("output_tokens"):
                metrics["effective_tokens_per_second"] = metrics["output_tokens"] / metrics["inference_s"]

    def _stream(self, response, metrics, started, deadline, timer=None):
        pieces, size, done, finish = [], 0, False, None
        first = last = None
        while True:
            if timer:
                timer(first is not None)
            line = response.readline(128_000)
            if not line:
                break
            if time.monotonic() >= deadline:
                raise TimeoutError
            size += len(line)
            if len(line) >= 128_000 or size > 4_000_000:
                raise ValueError
            if not line.strip() or line.startswith(b":"):
                continue
            if not line.startswith(b"data:"):
                raise ValueError
            data = line[5:].strip()
            if data == b"[DONE]":
                done = True
                break
            chunk = json.loads(data)
            if "error" in chunk or chunk.get("model", self.profile.served_model) != self.profile.served_model:
                raise ValueError
            if usage := chunk.get("usage"):
                for key, target in (("prompt_tokens", "input_tokens"), ("completion_tokens", "output_tokens")):
                    if type(usage[key]) is not int or usage[key] < 0:
                        raise ValueError
                    metrics[target] = usage[key]
            for choice in chunk["choices"]:
                if choice["index"] != 0 or finish is not None:
                    raise ValueError
                delta = choice["delta"]
                if delta.get("tool_calls") or delta.get("reasoning") or delta.get("reasoning_content"):
                    raise ValueError
                if part := delta.get("content"):
                    last = time.monotonic() - started
                    if first is None:
                        first = last
                        metrics["inference_first_visible_s"] = first
                        metrics["first_visible_token_s"] = first
                    pieces.append(part)
                finish = choice.get("finish_reason")
        metrics["done_reason"] = finish if finish in ("length", "stop") else None
        metrics["hit_output_limit"] = finish == "length"
        tokens = metrics.get("output_tokens")
        if first is not None and tokens and tokens > 1:
            metrics["visible_tpot_s"] = (last - first) / (tokens - 1)
        if not done or finish != "stop":
            reason = "truncated_json" if finish == "length" else "incomplete_stream"
            raise InvalidInvestigationResponse("Incomplete investigation.", reason=reason)
        if (metrics.get("input_tokens") != metrics["prompt_budget_tokens"]
                or not tokens or tokens > self.profile.output_tokens):
            raise InvestigationError("Unexpected token usage.", {"failure_reason": "usage_mismatch"})
        content = "".join(pieces)
        if len(content) > 24000:
            raise InvalidInvestigationResponse("Output too large.", reason="response_limit")
        try:
            return json.loads(content)
        except ValueError:
            raise InvalidInvestigationResponse("Invalid investigation JSON.", reason="invalid_json") from None
