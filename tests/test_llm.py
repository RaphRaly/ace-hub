"""The judge's model call: local by default, no key leaves, one retry on a malformed reply, never raises."""
import json

import httpx

from ace_hub import llm

SCHEMA = {"type": "object"}


def serve(monkeypatch, replies, seen):
    it = iter(replies)

    def fake(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content) | {"_url": str(request.url)})
        return httpx.Response(200, json={"choices": [{"message": {"content": next(it)}}]})
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(fake))


def test_local_by_default_without_response_format(monkeypatch):
    monkeypatch.delenv("ACE_LLM", raising=False)
    seen = []
    serve(monkeypatch, ['```json\n{"on_topic": true}\n```'], seen)
    answer = llm.complete_json("judge", "s", "u", SCHEMA)
    assert answer.source == "llm" and answer.data == {"on_topic": True}
    assert seen[0]["_url"] == "http://127.0.0.1:8080/v1/chat/completions" and "response_format" not in seen[0]


def test_a_malformed_reply_gets_one_more_try(monkeypatch):
    seen = []
    serve(monkeypatch, ["Sure!", '{"ok": 1}'], seen)
    assert llm.complete_json("judge", "s", "u", SCHEMA).data == {"ok": 1} and len(seen) == 2


def test_a_server_error_is_a_fallback_not_an_exception(monkeypatch):
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(500)))
    assert llm.complete_json("judge", "s", "u", SCHEMA).source == "fallback"


def test_a_cloud_provider_without_key_is_a_fallback(monkeypatch):
    monkeypatch.setenv("ACE_LLM", "openrouter")
    monkeypatch.setenv("OPENROUTER_API_KEY", "")
    assert llm.complete_json("judge", "s", "u", SCHEMA).reason == "no API key"
