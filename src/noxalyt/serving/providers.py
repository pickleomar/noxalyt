"""Operator-selected local providers. No model management or remote endpoints."""

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from pathlib import Path

from noxalyt.slm.investigate import InferenceSettings, MODELS, OllamaClient, validate_decision
from .adapter import VersionedServingAdapter
from .vllm import VLLMClient


@dataclass(frozen=True)
class Profile:
    provider: str
    alias: str
    context: int = 4096
    output_tokens: int = 512
    port: int | None = None
    served_model: str | None = None
    artifact_sha256: str | None = None
    quantization: str | None = None
    max_num_seqs: int = 1
    max_num_batched_tokens: int | None = None
    gpu_memory_utilization: float | None = None
    enforce_eager: bool | None = None
    enable_prefix_caching: bool | None = None
    enable_chunked_prefill: bool | None = None
    kv_cache_dtype: str | None = None
    attention_backend: str | None = None
    timeout: int = 120
    first_token_timeout: int | None = None

    def __post_init__(self):
        if self.provider not in ('vllm', 'ollama', 'fake') or self.alias not in MODELS:
            raise ValueError("Unknown provider or model alias")
        for value in (self.context, self.output_tokens, self.max_num_seqs, self.timeout):
            if type(value) is not int or value < 1:
                raise ValueError("Expected positive integer limits")
        if self.output_tokens >= self.context or self.timeout > 300:
            raise ValueError("Invalid output budget or timeout")
        if self.first_token_timeout is not None and (
            self.provider != "vllm" or type(self.first_token_timeout) is not int
            or not 0 < self.first_token_timeout <= self.timeout
        ):
            raise ValueError("Invalid vLLM first-token timeout")
        if self.port is not None and (type(self.port) is not int or not 1 <= self.port <= 65535):
            raise ValueError("Invalid port")
        if self.provider == 'vllm' and (not isinstance(self.served_model, str)
                                        or not self.served_model.strip()):
            raise ValueError("vLLM requires an explicit served_model")
        if self.artifact_sha256 is not None and not re.fullmatch('[0-9a-f]{64}', self.artifact_sha256):
            raise ValueError("Invalid artifact digest")
        for option in (self.enforce_eager, self.enable_prefix_caching, self.enable_chunked_prefill):
            if option is not None and type(option) is not bool:
                raise ValueError("Invalid boolean setting")
        for option in (self.quantization, self.kv_cache_dtype, self.attention_backend):
            if option is not None and not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', option):
                raise ValueError("Invalid runtime descriptor")
        batch = self.max_num_batched_tokens
        if batch is not None and (type(batch) is not int or batch < self.max_num_seqs):
            raise ValueError("Invalid batch size")
        gpu = self.gpu_memory_utilization
        if gpu is not None and (type(gpu) not in (int, float) or not 0 < gpu <= 1):
            raise ValueError("Invalid GPU budget")

    @property
    def settings(self):
        return InferenceSettings(self.context, self.output_tokens, self.timeout,
                                 self.port or (8002 if self.provider == 'vllm' else 11434))

    def metadata(self):
        data = asdict(self)
        # A served ID can be a private absolute path.
        data.pop("served_model")
        data["port"] = self.settings.port
        return data

    @property
    def fingerprint(self):
        return hashlib.sha256(json.dumps(asdict(self), sort_keys=True).encode()).hexdigest()


class FakeClient:
    def __init__(self, settings):
        self.settings = settings

    def investigate(self, alias, packet):
        decision = validate_decision(dict(verdict="insufficient_evidence", risk="unknown",
                                          claims=[], limitations=["Synthetic provider."]), packet)
        return {"decision": decision, "metrics": {"source": "fake"}}


def create_client(profile):
    if profile.provider == "vllm":
        backend = VLLMClient(profile)
    elif profile.provider == "fake":
        backend = FakeClient(profile.settings)
    else:
        backend = OllamaClient(profile.settings)
    return VersionedServingAdapter(backend, profile=profile)


def load_profile(path):
    data = json.loads(Path(path).read_text())
    if not isinstance(data, dict):
        raise ValueError("Expected a JSON profile object")
    if isinstance(data.get("served_model"), str) and data["served_model"].startswith("~/"):
        data["served_model"] = str(Path(data["served_model"]).expanduser())
    return Profile(**data)
