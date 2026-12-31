"""Versioned local SLM serving registry and adapter."""

from .adapter import ServingAdapter, VersionedServingAdapter
from .providers import Profile, create_client, load_profile
from .vllm import VLLMClient
from .registry import (
    MODEL_CONFIGS,
    PROMPT_CONFIGS,
    PROMPT_TEMPLATE_SHA256,
    SERVING_CONFIGS,
    SERVING_CONFIG_VERSION,
    SERVING_REGISTRY_VERSION,
    ModelConfig,
    PromptConfig,
    ServingConfig,
    get_model_config,
    get_prompt_config,
    resolve_model_config,
    serving_config_for,
    serving_metadata_for,
)

__all__ = [
    "Profile",
    "create_client",
    "load_profile",
    "VLLMClient",
    "MODEL_CONFIGS",
    "PROMPT_CONFIGS",
    "PROMPT_TEMPLATE_SHA256",
    "SERVING_CONFIGS",
    "SERVING_CONFIG_VERSION",
    "SERVING_REGISTRY_VERSION",
    "ModelConfig",
    "PromptConfig",
    "ServingAdapter",
    "ServingConfig",
    "VersionedServingAdapter",
    "get_model_config",
    "get_prompt_config",
    "resolve_model_config",
    "serving_config_for",
    "serving_metadata_for",
]
