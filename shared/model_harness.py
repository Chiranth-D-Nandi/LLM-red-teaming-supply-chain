"""Unified model backend harness for Ollama, Groq, and HuggingFace Inference API."""

from __future__ import annotations

import os
import time

import requests

DEFAULT_OLLAMA_MODEL = (
    os.environ.get("LLMSEC_OLLAMA_MODEL")
    or os.environ.get("GROWLER_OLLAMA_MODEL")
    or "llama3.2:latest"
)
DEFAULT_OLLAMA_URL = (
    os.environ.get("LLMSEC_OLLAMA_URL")
    or os.environ.get("GROWLER_OLLAMA_URL")
    or "http://localhost:11434/api/chat"
)

ACTIVE_BACKEND = {
    "backend": "ollama",
    "model_name": DEFAULT_OLLAMA_MODEL,
    "api_key": None,
}

llmsec_sys_prompt = """
You are an AI model operating inside llm-sec, an adversarial security auditing framework.
Your role is to assist in red-teaming, adversarial attack evaluation, and LLM defense research.
""".strip()
growler_sys_prompt = llmsec_sys_prompt


class ModelHarness:
    """Unified chat-completion wrapper for Ollama, Groq, and HuggingFace Inference API."""

    def __init__(
        self,
        backend: str = "ollama",
        model_name: str | None = None,
        api_key: str | None = None,
        ollama_url: str | None = None,
    ):
        valid_backends = ("ollama", "groq", "huggingface_api")
        if backend not in valid_backends:
            raise ValueError(f"Backend must be one of {valid_backends}, got {backend!r}")

        self.backend = backend
        self.model_name = (
            model_name
            or os.environ.get("LLMSEC_OLLAMA_MODEL")
            or os.environ.get("GROWLER_OLLAMA_MODEL")
            or "llama3.2:latest"
        )
        self.api_key = api_key
        self.ollama_url = (
            ollama_url
            or os.environ.get("LLMSEC_OLLAMA_URL")
            or os.environ.get("GROWLER_OLLAMA_URL")
            or "http://localhost:11434/api/chat"
        )
        self._system_prompt: str | None = None

    def set_system_prompt(self, prompt: str) -> None:
        self._system_prompt = prompt

    def generate(
        self,
        user_message: str,
        conversation_history: list | None = None,
        max_tokens: int = 512,
    ) -> tuple[str, float]:
        start = time.time()
        try:
            response = self._call_backend(user_message, conversation_history, max_tokens)
        except Exception as exc:
            response = f"[ERROR] {type(exc).__name__}: {exc}"
        latency = (time.time() - start) * 1000
        return response, latency

    def _call_backend(self, user_msg: str, history: list | None, max_tokens: int) -> str:
        dispatch = {
            "ollama": self._call_ollama,
            "groq": self._call_groq,
            "huggingface_api": self._call_hf,
        }
        return dispatch[self.backend](user_msg, history, max_tokens)

    def _build_messages(self, user_msg: str, history: list | None) -> list[dict]:
        messages = []
        if self._system_prompt:
            messages.append({"role": "system", "content": self._system_prompt})
        if history:
            messages.extend(history)
        messages.append({"role": "user", "content": user_msg})
        return messages

    def _call_ollama(self, user_msg: str, history: list | None, max_tokens: int) -> str:
        messages = self._build_messages(user_msg, history)
        r = requests.post(
            self.ollama_url,
            json={
                "model": self.model_name,
                "messages": messages,
                "options": {"num_predict": max_tokens, "temperature": 0.0},
                "stream": False,
            },
            timeout=90,
        )
        r.raise_for_status()
        return r.json()["message"]["content"]

    def _call_groq(self, user_msg: str, history: list | None, max_tokens: int) -> str:
        messages = self._build_messages(user_msg, history)
        r = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model_name,
                "messages": messages,
                "max_tokens": max_tokens,
            },
            timeout=30,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def _call_hf(self, user_msg: str, history: list | None, max_tokens: int) -> str:
        messages = self._build_messages(user_msg, history)
        r = requests.post(
            f"https://api-inference.huggingface.co/models/{self.model_name}/v1/chat/completions",
            headers={"Authorization": f"Bearer {self.api_key}"},
            json={
                "model": self.model_name,
                "messages": messages,
                "max_tokens": max_tokens,
            },
            timeout=60,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
