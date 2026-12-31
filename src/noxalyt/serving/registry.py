"""Versioned model, prompt, and serving configuration registry.

The inference constants in :mod:`noxalyt.slm.investigate` remain the source of
truth for model tags, digest pins, prompt text, and inference defaults. This
module gives those values stable versioned IDs and compact metadata that can be
recorded with each run without persisting the prompt text or model input.
"""

from dataclasses import dataclass
import hashlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .providers import Profile

from noxalyt.slm.investigate import (
    MODELS,
    PROMPT_VERSION,
    TEMPLATE,
    InferenceSettings,
)


SERVING_REGISTRY_VERSION = "serving-registry-v1"
SERVING_CONFIG_VERSION = "v1"
RUNTIME_BACKEND = "ollama"
TEMPERATURE = 0
SEED = 42
THINK = False


@dataclass(frozen=True)
class ModelConfig:
    """A pinned or named local model alias."""

    model_config_id: str
    alias: str
    model: str
    expected_digest_prefix: str | None
    family: str

    def metadata(self):
        return {
            "model_alias": self.alias,
            "model": self.model,
            "model_config_id": self.model_config_id,
            "model_family": self.family,
            "model_digest_pin": self.expected_digest_prefix,
        }


@dataclass(frozen=True)
class PromptConfig:
    """A versioned investigation prompt and its deterministic content hash."""

    prompt_config_id: str
    prompt_version: str
    template_sha256: str

    def metadata(self):
        return {
            "prompt_version": self.prompt_version,
            "prompt_config_id": self.prompt_config_id,
            "prompt_template_sha256": self.template_sha256,
        }


@dataclass(frozen=True)
class ServingConfig:
    """A versioned combination of model, prompt, runtime backend, and limits."""

    serving_config_id: str
    model_config: ModelConfig
    prompt_config: PromptConfig
    runtime_backend: str = RUNTIME_BACKEND
    context: int = 4096
    output_tokens: int = 1024
    temperature: int = TEMPERATURE
    seed: int = SEED
    think: bool = THINK
    profile: "Profile | None" = None

    def metadata(self):
        """Return compact metadata suitable for run metrics and audit rows."""
        return {
            **self.model_config.metadata(),
            **({"model": self.model_config.alias, "model_digest_pin": None}
               if self.runtime_backend != "ollama" else {}),
            **({"declared_profile": self.profile.metadata(),
                "profile_sha256": self.profile.fingerprint} if self.profile else {}),
            **self.prompt_config.metadata(),
            "serving_config_id": self.serving_config_id,
            "serving_registry_version": SERVING_REGISTRY_VERSION,
            "runtime_backend": self.runtime_backend,
        }

    def report(self):
        """Return configuration metadata plus limits for benchmark summaries."""
        return {
            **self.metadata(),
            "settings": {
                "num_ctx": self.context,
                "num_predict": self.output_tokens,
                "temperature": self.temperature,
                "seed": self.seed,
                "think": self.think,
            },
        }


# Versioned IDs are bumped when the alias mapping or digest pin changes.
_MODEL_CONFIGS = {
    alias: ModelConfig(
        model_config_id=f"model:{alias}:{SERVING_CONFIG_VERSION}",
        alias=alias,
        model=model,
        expected_digest_prefix=digest_prefix,
        family=family,
    )
    for alias, (model, digest_prefix), family in (
        ("mist", MODELS["mist"], "MiST-8B-GGUF"),
        ("qwen3-base", MODELS["qwen3-base"], "Qwen3-8B-Base"),
        ("qwen-modified", MODELS["qwen-modified"], "Qwen3-8B-abliterated"),
        ("qwen", MODELS["qwen"], "Qwen3-8B"),
        ("phi", MODELS["phi"], "Phi-4-mini"),
        ("qwen-small", MODELS["qwen-small"], "Qwen3.5-4B"),
    )
}
if set(_MODEL_CONFIGS) != set(MODELS):
    raise RuntimeError("The serving model registry does not cover all model aliases.")
MODEL_CONFIGS = _MODEL_CONFIGS

PROMPT_TEMPLATE_SHA256 = hashlib.sha256(TEMPLATE.encode("utf-8")).hexdigest()
_PROMPT_CONFIG = PromptConfig(
    prompt_config_id=f"prompt:{PROMPT_VERSION}",
    prompt_version=PROMPT_VERSION,
    template_sha256=PROMPT_TEMPLATE_SHA256,
)
PROMPT_CONFIGS = {PROMPT_VERSION: _PROMPT_CONFIG}


def resolve_model_config(alias):
    """Resolve a known alias or exact Ollama tag to its model configuration."""
    if not isinstance(alias, str):
        raise KeyError("Unknown model alias.")
    if alias in MODEL_CONFIGS:
        return MODEL_CONFIGS[alias]
    for config in MODEL_CONFIGS.values():
        if config.model == alias:
            return config
    raise KeyError(f"Unknown model alias: {alias}")


def get_model_config(alias):
    """Compatibility alias for callers that prefer an explicit getter."""
    return resolve_model_config(alias)


def get_prompt_config(prompt_version=PROMPT_VERSION):
    """Resolve a versioned prompt configuration or fail closed."""
    try:
        return PROMPT_CONFIGS[prompt_version]
    except KeyError as exc:
        raise ValueError(f"Unknown prompt version: {prompt_version}") from exc


def serving_config_for(alias, settings=None, prompt_version=PROMPT_VERSION, *, profile=None):
    """Build the versioned serving configuration for an alias and limits."""
    model_config = resolve_model_config(alias)
    prompt_config = get_prompt_config(prompt_version)
    backend = profile.provider if profile else RUNTIME_BACKEND
    if profile:
        if model_config.alias != profile.alias:
            raise ValueError("Profile does not serve requested alias")
        settings = profile.settings
    settings = settings or InferenceSettings()
    context = int(settings.context)
    output_tokens = int(settings.output_tokens)
    serving_config_id = (
        f"serving:{backend}:{model_config.alias}:{prompt_config.prompt_version}:"
        f"ctx{context}:out{output_tokens}:"
        f"temp{TEMPERATURE}:seed{SEED}:think{str(THINK).lower()}:{SERVING_CONFIG_VERSION}"
    )
    if profile:
        serving_config_id += f":profile-v1:{profile.fingerprint}"
    return ServingConfig(
        profile=profile,
        serving_config_id=serving_config_id,
        model_config=model_config,
        prompt_config=prompt_config,
        runtime_backend=backend,
        context=context,
        output_tokens=output_tokens,
        temperature=TEMPERATURE,
        seed=SEED,
        think=THINK,
    )


def serving_metadata_for(alias, settings=None, prompt_version=PROMPT_VERSION):
    """Return only the compact metadata for a model alias and limits."""
    return serving_config_for(alias, settings, prompt_version).metadata()


SERVING_CONFIGS = {
    alias: serving_config_for(alias)
    for alias in MODEL_CONFIGS
}
