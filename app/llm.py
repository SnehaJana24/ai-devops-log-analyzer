"""Pluggable LLM backends: Anthropic (paid), Google Gemini (free tier) and Ollama (local)."""
import os

import anthropic
import httpx

PROVIDERS = ("anthropic", "gemini", "ollama")


class LLMError(Exception):
    """Raised for any provider problem; the message is safe to show to the user."""


def pick_provider():
    """LLM_PROVIDER wins; otherwise use whichever API key is set. None = no AI available."""
    choice = os.getenv("LLM_PROVIDER", "").strip().lower()
    if choice:
        if choice not in PROVIDERS:
            raise LLMError(f"Unknown LLM_PROVIDER '{choice}'. Use one of: {', '.join(PROVIDERS)}")
        return choice
    if os.getenv("ANTHROPIC_API_KEY"):
        return "anthropic"
    if os.getenv("GEMINI_API_KEY"):
        return "gemini"
    return None


def complete(provider: str, prompt: str) -> str:
    return {"anthropic": _anthropic, "gemini": _gemini, "ollama": _ollama}[provider](prompt)


def _anthropic(prompt: str) -> str:
    if not os.getenv("ANTHROPIC_API_KEY"):
        raise LLMError("ANTHROPIC_API_KEY is not set")
    try:
        msg = anthropic.Anthropic().messages.create(
            model=os.getenv("ANTHROPIC_MODEL", "claude-sonnet-5-5"),
            max_tokens=2000,
            messages=[{"role": "user", "content": prompt}],
        )
    except anthropic.APIError as e:
        raise LLMError(f"Claude API error: {e}") from e
    return "".join(b.text for b in msg.content if b.type == "text")


_GEMINI_HINTS = {
    400: " (bad request; check GEMINI_MODEL and your API key)",
    403: " (key rejected or not allowed in your region)",
    404: " (model not found; check GEMINI_MODEL against the names in Google AI Studio)",
    429: " (free-tier rate limit reached; wait a minute and try again)",
}


def _gemini(prompt: str) -> str:
    key = os.getenv("GEMINI_API_KEY")
    if not key:
        raise LLMError("GEMINI_API_KEY is not set")
    model = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    body = {
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.2},
    }
    try:
        r = httpx.post(url, headers={"x-goog-api-key": key}, json=body, timeout=90)
    except httpx.HTTPError as e:
        raise LLMError(f"Could not reach the Gemini API: {e}") from e
    if r.status_code != 200:
        hint = _GEMINI_HINTS.get(r.status_code, "")
        raise LLMError(f"Gemini API error {r.status_code}{hint}: {r.text[:200]}")
    try:
        parts = r.json()["candidates"][0]["content"]["parts"]
    except (KeyError, IndexError, TypeError, ValueError) as e:
        raise LLMError("Gemini returned an unexpected or blocked response") from e
    return "".join(p.get("text", "") for p in parts)


def _ollama(prompt: str) -> str:
    base = os.getenv("OLLAMA_URL", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "llama3.2")
    body = {"model": model, "prompt": prompt, "stream": False, "format": "json",
            "options": {"temperature": 0.2}}
    try:
        r = httpx.post(f"{base}/api/generate", json=body, timeout=300)
    except httpx.HTTPError as e:
        raise LLMError(f"Could not reach Ollama at {base}. Is it running? ({e})") from e
    if r.status_code != 200:
        raise LLMError(f"Ollama error {r.status_code}: {r.text[:200]} (did you run 'ollama pull {model}'?)")
    return r.json().get("response", "")
