import json
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import llm, main

client = TestClient(main.app)
CAPTURED = []
REPLY = '{"severity":"low","summary":"ok"}'
LOGS = "ERROR [api] login failed password=hunter2 token=abc123456789 for bob@example.com"


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for k in ("LLM_PROVIDER", "GEMINI_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    CAPTURED.clear()


class FakeAnthropic:
    def __init__(self):
        self.messages = self

    def create(self, **kwargs):
        CAPTURED.append(json.dumps(kwargs))
        return SimpleNamespace(content=[SimpleNamespace(type="text", text="Here: " + REPLY)])


class FakeResponse:
    def __init__(self, status_code=200, data=None, text=""):
        self.status_code, self._data, self.text = status_code, data or {}, text

    def json(self):
        return self._data


def fake_post(response):
    def post(url, **kwargs):
        CAPTURED.append(json.dumps(kwargs.get("json")))
        return response
    return post


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_no_provider_returns_scan_only():
    body = client.post("/analyze", json={"logs": "ERROR [api] boom"}).json()
    assert body["diagnosis"] is None and body["scan"]["counts"]["ERROR"] == 1
    assert "No AI provider" in body["warning"]


def test_anthropic_gets_redacted_logs(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setattr(llm.anthropic, "Anthropic", FakeAnthropic)
    body = client.post("/analyze", json={"logs": LOGS}).json()
    assert "hunter2" not in CAPTURED[0] and "bob@example.com" not in CAPTURED[0]
    assert body["provider"] == "anthropic" and body["diagnosis"]["severity"] == "low"
    assert body["redactions"]["key_value"] >= 1


def test_gemini_gets_redacted_logs(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    data = {"candidates": [{"content": {"parts": [{"text": REPLY}]}}]}
    monkeypatch.setattr(llm.httpx, "post", fake_post(FakeResponse(200, data)))
    body = client.post("/analyze", json={"logs": LOGS}).json()
    assert "hunter2" not in CAPTURED[0] and "bob@example.com" not in CAPTURED[0]
    assert body["provider"] == "gemini" and body["diagnosis"]["summary"] == "ok"


def test_gemini_rate_limit_is_explained(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test")
    monkeypatch.setattr(llm.httpx, "post", fake_post(FakeResponse(429, text="quota")))
    r = client.post("/analyze", json={"logs": "ERROR [api] boom"})
    assert r.status_code == 502 and "rate limit" in r.json()["detail"]


def test_ollama_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "ollama")
    monkeypatch.setattr(llm.httpx, "post", fake_post(FakeResponse(200, {"response": REPLY})))
    body = client.post("/analyze", json={"logs": "ERROR [api] boom"}).json()
    assert body["provider"] == "ollama" and body["diagnosis"]["severity"] == "low"


def test_unknown_provider_is_a_clear_error(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "banana")
    assert client.post("/analyze", json={"logs": "x"}).status_code == 400
