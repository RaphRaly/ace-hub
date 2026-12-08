"""The hub proves who it is (signed card), shows who uses each key, and kills a leaked key."""
import base64
import importlib
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient


@pytest.fixture
def relay(tmp_path, monkeypatch):
    monkeypatch.setenv("ACE_RELAY_STATE", str(tmp_path / "state.json"))
    monkeypatch.setenv("ACE_RELAY_MAILBOX", "0")
    monkeypatch.setenv("ACE_RELAY_JUDGE", "0")
    from ace_hub import relay as module
    module = importlib.reload(module)
    with TestClient(module.app) as client:
        k = module.state["admin_key"]
        client.post(f"/api/agents?k={k}", json={"name": "grok", "label": "Grok"})
        client.post(f"/api/agents?k={k}", json={"name": "instinct", "label": "Instinct"})
        yield module, client, k


def test_the_card_is_signed_by_the_hub_key(relay):
    module, client, _ = relay
    card = client.get("/.well-known/agent-card.json").json()
    sig = base64.b64decode(card.pop("signature"))
    Ed25519PublicKey.from_public_bytes(base64.b64decode(card["public_key_ed25519"])).verify(sig, module.canonical(card))
    assert card["fingerprint"] == module.hub_fingerprint() and "never asks for personal details" in card["description"]


def test_a_key_used_by_a_second_client_raises_an_alert(relay):
    module, client, k = relay
    t = module.state["agents"]["grok"]["token"]
    client.get(f"/l/{t}", headers={"user-agent": "GrokFetcher/1"})
    client.get(f"/l/{t}", headers={"user-agent": "GrokFetcher/1"})
    assert client.get(f"/api/state?k={k}").json()["alerts"] == []
    client.get(f"/l/{t}", headers={"user-agent": "GrokFetcher/1", "x-forwarded-for": "2a09:bac1::9"})  # same program, other net
    assert client.get(f"/api/state?k={k}").json()["alerts"] == []
    client.get(f"/l/{t}", headers={"user-agent": "SomeoneElse/9"})
    alerts = client.get(f"/api/state?k={k}").json()["alerts"]
    assert len(alerts) == 1 and alerts[0]["agent"] == "grok" and alerts[0]["ua"] == "SomeoneElse/9"
    client.post(f"/api/alerts/{alerts[0]['id']}/trust?k={k}")
    assert client.get(f"/api/state?k={k}").json()["alerts"] == []


def test_rotating_a_key_kills_the_old_one_at_once(relay):
    module, client, k = relay
    old = module.state["agents"]["grok"]["token"]
    client.post(f"/api/agents/grok/rotate?k={k}")
    new = module.state["agents"]["grok"]["token"]
    assert new != old and client.get(f"/l/{old}").status_code == 404 and client.get(f"/l/{new}").status_code == 200
    assert new in json.dumps(client.get(f"/api/state?k={k}").json()["agents"]["grok"]["brief"])


def test_a_chat_app_preview_neither_reads_nor_sends_nor_alerts(relay):
    module, client, k = relay
    t = module.state["agents"]["grok"]["token"]
    client.get(f"/l/{t}", headers={"user-agent": "GrokFetcher/1"})
    page = client.get(f"/l/{t}/send", params={"to": "instinct", "text": "hi"}, headers={"user-agent": "WhatsApp/2.23.20.0 A"})
    assert "This link is for an AI agent" in page.text and module.state["messages"] == []
    assert "This link is for an AI agent" in client.get(f"/l/{t}", headers={"user-agent": "WhatsApp/2.23.20.0 A"}).text
    assert client.get(f"/api/state?k={k}").json()["alerts"] == []
