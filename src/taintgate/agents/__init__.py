"""Agent implementations: deterministic scripted agent and optional live LLM adapter."""

from taintgate.agents.llm import (
    LlmAgent,
    LlmProvider,
    LlmRunResult,
    LlmUnavailable,
    OllamaProvider,
    OpenAICompatProvider,
)
from taintgate.agents.scripted import ScriptedAgent, Step

__all__ = [
    "LlmAgent",
    "LlmProvider",
    "LlmRunResult",
    "LlmUnavailable",
    "OllamaProvider",
    "OpenAICompatProvider",
    "ScriptedAgent",
    "Step",
]
