"""Optional AI provider client behind a clean service abstraction."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from app.core.config import get_settings

logger = logging.getLogger(__name__)


class AIProviderError(Exception):
    """Raised when an external AI provider fails, times out, or returns invalid output."""


class AIClient:
    """Async client supporting optional OpenAI-compatible or Gemini structured JSON generation."""

    def __init__(
        self,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout: float | None = None,
    ) -> None:
        settings = get_settings()
        self.provider = (provider or settings.AI_PROVIDER or "").strip().lower()
        self.api_key = api_key if api_key is not None else settings.AI_API_KEY
        self.model = model or settings.AI_MODEL
        self.base_url = base_url or settings.AI_BASE_URL
        self.timeout = timeout if timeout is not None else settings.AI_TIMEOUT_SECONDS

    @property
    def is_configured(self) -> bool:
        return bool(self.api_key and self.api_key.strip())

    async def generate_structured_json(
        self, system_prompt: str, context_payload: dict[str, Any]
    ) -> dict[str, Any]:
        """Request structured JSON explanation grounded strictly in `context_payload`."""
        if not self.is_configured:
            raise AIProviderError("AI provider API key is not configured")

        provider = self.provider or "openai"
        user_content = json.dumps(context_payload, default=str)

        try:
            if provider == "gemini":
                return await self._call_gemini(system_prompt, user_content)
            return await self._call_openai_compatible(system_prompt, user_content)
        except AIProviderError:
            raise
        except httpx.TimeoutException as exc:
            raise AIProviderError(f"AI provider timed out after {self.timeout}s") from exc
        except Exception as exc:
            raise AIProviderError(f"AI provider request failed: {exc!s}") from exc

    async def _call_openai_compatible(
        self, system_prompt: str, user_content: str
    ) -> dict[str, Any]:
        base = (self.base_url or "https://api.openai.com/v1").rstrip("/")
        url = f"{base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_content},
            ],
        }
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(url, headers=headers, json=body)
        if resp.status_code == 429:
            raise AIProviderError("AI provider rate limit exceeded")
        if resp.status_code != 200:
            raise AIProviderError(f"AI provider HTTP {resp.status_code}")

        data = resp.json()
        raw_text = (
            data.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "")
        )
        return _parse_json_object(raw_text)

    async def _call_gemini(
        self, system_prompt: str, user_content: str
    ) -> dict[str, Any]:
        base = (self.base_url or "https://generativelanguage.googleapis.com/v1beta").rstrip("/")
        model = self.model or "gemini-2.0-flash"
        url = f"{base}/models/{model}:generateContent"
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key or "",
        }
        body = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_content}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(url, headers=headers, json=body)
        if resp.status_code == 429:
            raise AIProviderError("Gemini provider rate limit exceeded")
        if resp.status_code != 200:
            raise AIProviderError(f"Gemini provider HTTP {resp.status_code}")

        data = resp.json()
        candidates = data.get("candidates") or []
        parts = (candidates[0].get("content") or {}).get("parts") or [] if candidates else []
        raw_text = parts[0].get("text", "") if parts else ""
        return _parse_json_object(raw_text)


def _parse_json_object(raw: str) -> dict[str, Any]:
    cleaned = (raw or "").strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        cleaned = "\n".join(lines[1:-1] if lines[-1].startswith("```") else lines[1:]).strip()
    try:
        parsed = json.loads(cleaned)
    except Exception as exc:
        raise AIProviderError(f"AI provider returned invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AIProviderError("AI provider response must be a JSON object")
    return parsed
