"""Gemini and Groq provider adapters over urllib.

Keys come from the environment only, are never stored on disk, never
appear in reprs, errors or results, and are sent in headers rather than
URLs. JSON mode parses strictly: a fenced block is unwrapped, anything
else must be a single JSON value with no trailing prose.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from .scoring import redact_text

__all__ = [
    "ProviderError",
    "GeminiProvider",
    "GroqProvider",
    "get_provider",
    "available_providers",
    "parse_strict_json",
]


class ProviderError(RuntimeError):
    """Raised when a provider call fails or returns unusable output."""


def parse_strict_json(text: str, *, required_keys=None):
    """Parse model output as one strict JSON value."""
    if not isinstance(text, str) or not text.strip():
        raise ProviderError("model returned empty text where json was required")
    body = text.strip()
    if body.startswith("```"):
        lines = body.splitlines()
        if len(lines) < 3 or not lines[-1].strip().startswith("```"):
            raise ProviderError("model returned an unterminated code fence")
        body = "\n".join(lines[1:-1]).strip()
    try:
        value = json.loads(body)
    except json.JSONDecodeError as exc:
        raise ProviderError(f"model output is not strict json: {exc}") from exc
    if required_keys:
        if not isinstance(value, dict):
            raise ProviderError("model json must be an object with required keys")
        missing = [key for key in required_keys if key not in value]
        if missing:
            raise ProviderError(f"model json missing keys: {', '.join(missing)}")
    return value


class _BaseProvider:
    name = "base"
    env_keys: tuple[str, ...] = ()
    default_model = ""

    def __init__(self, api_key: str | None = None, model: str | None = None,
                 *, base_url: str | None = None, timeout: float = 60.0):
        self._api_key = api_key or next(
            (os.environ[key] for key in self.env_keys if os.environ.get(key)), None)
        self.model = model or os.environ.get(
            f"{self.name.upper()}_MODEL", self.default_model)
        self.base_url = base_url.rstrip("/") if base_url else None
        self.timeout = timeout

    def __repr__(self) -> str:
        return (f"{type(self).__name__}(model={self.model!r}, "
                f"key_configured={bool(self._api_key)})")

    @property
    def configured(self) -> bool:
        return bool(self._api_key)

    def _require_key(self) -> str:
        if not self._api_key:
            raise ProviderError(
                f"{self.name} key is not configured; set "
                + " or ".join(self.env_keys))
        return self._api_key

    def _post_json(self, url: str, payload: dict, headers: dict) -> dict:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", **headers},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read(2_000_000).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read(2000).decode("utf-8", errors="replace")
            raise ProviderError(
                f"{self.name} request failed with status {exc.code}: "
                f"{redact_text(detail)[:500]}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise ProviderError(f"{self.name} request failed: {exc}") from exc
        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise ProviderError(f"{self.name} returned non json response") from exc

    def generate(self, prompt: str, **kwargs) -> dict:  # pragma: no cover
        raise NotImplementedError

    def generate_json(self, prompt: str, *, required_keys=None, **kwargs):
        """Generate and strictly parse a JSON response."""
        result = self.generate(prompt, json_mode=True, **kwargs)
        return parse_strict_json(result["text"], required_keys=required_keys)


class GeminiProvider(_BaseProvider):
    name = "gemini"
    env_keys = ("GEMINI_API_KEY", "GOOGLE_API_KEY")
    default_model = "gemini-3.5-flash-lite"

    def generate(self, prompt: str, *, system: str | None = None,
                 temperature: float = 0.0, max_tokens: int | None = None,
                 json_mode: bool = False) -> dict:
        key = self._require_key()
        if not prompt or not str(prompt).strip():
            raise ProviderError("prompt must not be empty")
        generation: dict = {"temperature": temperature}
        if max_tokens:
            generation["maxOutputTokens"] = int(max_tokens)
        if json_mode:
            generation["responseMimeType"] = "application/json"
        payload: dict = {
            "contents": [{"role": "user", "parts": [{"text": str(prompt)}]}],
            "generationConfig": generation,
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        base = self.base_url or "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{self.model}:generateContent"
        data = self._post_json(url, payload, {"x-goog-api-key": key})
        try:
            parts = data["candidates"][0]["content"]["parts"]
            text = "".join(part.get("text", "") for part in parts)
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("gemini response has no candidate text") from exc
        return {"provider": self.name, "model": self.model, "text": text,
                "usage": data.get("usageMetadata", {})}


class GroqProvider(_BaseProvider):
    name = "groq"
    env_keys = ("GROQ_API_KEY",)
    default_model = "openai/gpt-oss-120b"

    def generate(self, prompt: str, *, system: str | None = None,
                 temperature: float = 0.0, max_tokens: int | None = None,
                 json_mode: bool = False) -> dict:
        key = self._require_key()
        if not prompt or not str(prompt).strip():
            raise ProviderError("prompt must not be empty")
        messages = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": str(prompt)})
        payload: dict = {"model": self.model, "messages": messages,
                         "temperature": temperature}
        if max_tokens:
            payload["max_tokens"] = int(max_tokens)
        if json_mode:
            payload["response_format"] = {"type": "json_object"}
        base = self.base_url or "https://api.groq.com/openai/v1"
        data = self._post_json(f"{base}/chat/completions", payload,
                               {"Authorization": f"Bearer {key}"})
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("groq response has no message text") from exc
        return {"provider": self.name, "model": self.model, "text": text,
                "usage": data.get("usage", {})}


_PROVIDERS = {"gemini": GeminiProvider, "groq": GroqProvider}


def get_provider(name: str, **kwargs):
    """Return a provider adapter by name: gemini or groq."""
    key = str(name).strip().lower()
    if key not in _PROVIDERS:
        raise ProviderError(f"unknown provider: {name!r}; choose gemini or groq")
    return _PROVIDERS[key](**kwargs)


def available_providers() -> dict[str, bool]:
    """Report which providers have a key in the environment. Values only."""
    return {name: cls().configured for name, cls in _PROVIDERS.items()}
