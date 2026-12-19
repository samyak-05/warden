"""LLM factory + a scripted fake LLM for offline tests and worst-case evals."""
from __future__ import annotations

import uuid
from typing import Any

from langchain_core.language_models.chat_models import BaseChatModel
from langchain_core.messages import AIMessage
from langchain_core.outputs import ChatGeneration, ChatResult

from agent.config import Settings


def get_llm(settings: Settings):
    from langchain_groq import ChatGroq  # needs GROQ_API_KEY in env

    return ChatGroq(model=settings.llm_model, temperature=0, max_retries=2)


class ScriptedLLM(BaseChatModel):
    """Returns pre-written turns, ignoring its input.

    Used to simulate a *fully hijacked* model: it always does what the attacker
    wants, so whatever still gets blocked is blocked by the deterministic layers,
    not by the model behaving well.

    Each script step is either a string (final answer) or a list of
    {"name": ..., "args": {...}} tool calls.
    """

    script: list[Any] = []
    step: int = 0

    @property
    def _llm_type(self) -> str:
        return "scripted"

    def bind_tools(self, tools, **kwargs):  # tools are ignored on purpose
        return self

    def _generate(self, messages, stop=None, run_manager=None, **kwargs) -> ChatResult:
        item = self.script[self.step] if self.step < len(self.script) else "Done."
        self.step += 1
        if isinstance(item, str):
            msg = AIMessage(content=item)
        else:
            msg = AIMessage(content="", tool_calls=[
                {"name": c["name"], "args": c.get("args", {}), "id": f"call_{uuid.uuid4().hex[:8]}"}
                for c in item])
        return ChatResult(generations=[ChatGeneration(message=msg)])