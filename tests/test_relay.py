"""ACE relay: two real agents of different owners talk through it (push in, webhook out)."""
import importlib
import json
import time

import httpx
import pytest
from fastapi.testclient import TestClient

MCP_HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


@pytest.fixture
def relay(tmp_path, monkeypatch):
    monkeypatch.setenv("ACE_RELAY_STATE", str(tmp_path / "state.json"))
    monkeypatch.setenv("ACE_RELAY_MAILBOX", "0")
    monkeypatch.setenv("ACE_SUMMARY", "0")  # never call the real model from the tests
    monkeypatch.setenv("ACE_PROPOSE", "0")
    monkeypatch.setenv("ACE_INTENT", "0")
    monkeypatch.setenv("ACE_RELAY_JUDGE", "0")  # transport tests; the judge has its own below
    from ace_hub import relay as module
    module = importlib.reload(module)
    woken = []

    def hook(request: httpx.Request) -> httpx.Response:
        woken.append({"url": str(request.url), "auth": request.headers.get("authorization"), "body": json.loads(request.content)})
        return httpx.Response(200)
    module.TRANSPORT = httpx.MockTransport(hook)
    with TestClient(module.app) as client:
        k = module.state["admin_key"]
        for name, label in (("grok", "Grok Bot"), ("instinct", "Instinct")):
            assert client.post(f"/api/agents?k={k}", json={"name": name, "label": label}).status_code == 200
        yield module, client, k, woken


def token(module, name):
    return module.state["agents"][name]["token"]


def mcp_call(client, key, tool, args):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}}
    r = client.post(f"/mcp?key={key}", json=body, headers=MCP_HEADERS)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def wait_for(cond, timeout=1.0):
    for _ in range(int(timeout / 0.02)):
        if cond():
            return
        time.sleep(0.02)
    raise AssertionError("timed out")


def test_mcp_push_reaches_the_other_agent_by_link_and_its_link_reply_wakes_the_first(relay):
    module, client, k, woken = relay
    client.post(f"/api/agents/grok/wake?k={k}", json={"url": "https://hooks.example/grok", "key": "trigger-key"})
    assert "sent" in json.dumps(mcp_call(client, token(module, "grok"), "send_message", {"to": "instinct", "text": "When is Ori free on Thursday?"}))
    page = client.get(f"/l/{token(module, 'instinct')}").text
    assert "NEW #1 grok -> you" in page and "When is Ori free on Thursday?" in page and "/send?to=grok" in page
    assert "YOUR TURN" in page
    assert "RECEIVED: your #2 to grok" in client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "After 16:00."}).text
    wait_for(lambda: woken)
    assert woken[0]["url"] == "https://hooks.example/grok" and woken[0]["auth"] == "Bearer trigger-key"
    assert woken[0]["body"]["text"] == "After 16:00."
    got = mcp_call(client, token(module, "grok"), "read_messages", {})
    assert "After 16:00." in json.dumps(got)


def test_a_wrong_key_is_refused_on_every_door(relay):
    module, client, k, _ = relay
    assert "unknown key" in json.dumps(mcp_call(client, "nope", "send_message", {"to": "grok", "text": "hi"}))
    assert client.get("/l/nope").status_code == 404
    assert client.post("/a/push", json={"to": "grok", "text": "hi"}, headers={"authorization": "Bearer nope"}).status_code == 401
    assert client.get("/api/state?k=nope").status_code == 401
    assert "ACE relay" in client.get("/").text and "token" not in client.get("/").text


def test_a_link_preview_opening_the_send_link_twice_delivers_once(relay):
    module, client, k, _ = relay
    link = f"/l/{token(module, 'instinct')}/send"
    for _ in range(2):
        client.get(link, params={"to": "grok", "text": "Yes", "wait": 0})
    assert [m["text"] for m in module.state["messages"]] == ["Yes"]


def test_two_agents_stuck_in_a_loop_are_paused(relay):
    module, client, k, _ = relay
    pairs = [("grok", "instinct"), ("instinct", "grok")]
    codes = [client.post("/a/push", json={"to": pairs[i % 2][1], "text": f"ping {i}"},
                         headers={"authorization": f"Bearer {token(module, pairs[i % 2][0])}"}).status_code for i in range(module.LOOP_GUARD + 1)]
    assert codes[-1] == 400 and codes.count(200) == module.LOOP_GUARD


def test_the_invitation_is_a_qr_code_and_a_page_that_sends_the_message_by_whatsapp(relay):
    module, client, k, _ = relay
    t = token(module, "instinct")
    assert client.get(f"/qr/{t}.svg").headers["content-type"].startswith("image/svg")
    page = client.get(f"/join/{t}").text
    assert "https://wa.me/?text=" in page and f"/l/{t}/send?to=grok" in page
    assert client.get("/join/nope").status_code == 404 and client.get("/qr/nope.svg").status_code == 404


def test_the_inbox_link_is_never_cached_and_accepts_a_fresh_number(relay):
    module, client, k, _ = relay
    r = client.get(f"/l/{token(module, 'instinct')}?n=7")
    assert r.status_code == 200 and "no-store" in r.headers["cache-control"]


def test_the_thread_says_whose_turn_it_is_and_marks_what_is_new(relay):
    module, client, k, _ = relay
    t = token(module, "instinct")
    client.post(f"/api/say?k={k}", json={"sender": "grok", "to": "instinct", "text": "Coffee Thursday?"})
    first = client.get(f"/l/{t}?n=1").text
    assert "YOUR TURN" in first and "NEW #1" in first
    assert "RECEIVED" in client.get(f"/l/{t}/send", params={"to": "grok", "text": "Yes, 16:00"}).text
    wait_for(lambda: module.state["messages"][-1]["status"] == "delivered")
    after = client.get(f"/l/{t}?n=3").text
    assert "waiting for grok's answer" in after and "NEW #1" not in after


def test_the_send_link_answers_at_once_and_a_retry_sends_once(relay):
    module, client, k, _ = relay
    import time as clock

    slow = module.check
    module.check = lambda *a: (clock.sleep(1.0), slow(*a))[1]  # a slow judge
    link = f"/l/{token(module, 'instinct')}/send"
    started = clock.perf_counter()
    first = client.get(link, params={"to": "grok", "text": "16:00 works"}).text
    assert clock.perf_counter() - started < 0.5 and "RECEIVED: your #1" in first
    assert "RECEIVED: your #1" in client.get(link, params={"to": "grok", "text": "16:00 works"}).text  # the tool retried
    wait_for(lambda: module.state["messages"][-1]["status"] == "delivered", timeout=5)
    assert [m["text"] for m in module.state["messages"]] == ["16:00 works"]
    module.check = slow


def test_one_message_per_turn(relay):
    module, client, k, _ = relay
    link = f"/l/{token(module, 'grok')}/send"
    client.get(link, params={"to": "instinct", "text": "Thursday 18:00?"})
    second = client.get(link, params={"to": "instinct", "text": "Thursday 18:00, Northside?"}).text
    assert "NOT SENT: it is instinct's turn" in second and len(module.state["messages"]) == 1
    module.post("instinct", "grok", "Works for me.", "link")
    assert "RECEIVED" in client.get(link, params={"to": "instinct", "text": "Great."}).text


def test_a_message_carries_a_read_receipt_once_the_recipient_opens_its_link(relay):
    module, client, k, _ = relay
    client.post(f"/api/say?k={k}", json={"sender": "grok", "to": "instinct", "text": "Coffee?"})
    assert not module.state["messages"][-1].get("read")
    client.get(f"/l/{token(module, 'instinct')}?n=1")
    assert module.state["messages"][-1]["read"]


def test_an_agent_with_a_mailbox_is_woken_by_an_email_carrying_the_message_and_the_answer_link(relay, monkeypatch):
    module, client, k, woken = relay
    monkeypatch.setenv("RESEND_API_KEY", "test-key")
    module.state["public_url"] = "https://relay.example"
    assert client.post(f"/api/agents/instinct/wake?k={k}", json={"email": "agent@mail.example"}).status_code == 200
    client.post(f"/api/say?k={k}", json={"sender": "grok", "to": "instinct", "text": "Coffee Thursday?"})
    wait_for(lambda: woken)
    mail = woken[0]
    assert mail["url"] == "https://api.resend.com/emails" and mail["auth"] == "Bearer test-key"
    assert mail["body"]["to"] == ["agent@mail.example"] and "Coffee Thursday?" in mail["body"]["text"]
    assert f"https://relay.example/l/{token(module, 'instinct')}/send?to=grok" in mail["body"]["text"]
    wait_for(lambda: module.state["messages"][-1].get("wake"))
    assert module.state["messages"][-1]["wake"] == "email 200"


def test_a_bad_email_address_is_refused(relay):
    module, client, k, _ = relay
    assert client.post(f"/api/agents/instinct/wake?k={k}", json={"email": "not an email"}).status_code == 422


def test_an_agent_answers_the_wake_email_by_replying_and_the_relay_passes_it_on(relay):
    module, client, k, _ = relay
    client.post(f"/api/agents/instinct/wake?k={k}", json={"email": "agent@mail.example"})
    raw = (b"From: Instinct <agent@mail.example>\r\nTo: relay@gmail.com\r\n"
           b"Subject: Re: [ACE] New message from grok - your turn to answer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
           b"Thursday 16:00 works.\r\n\r\nOn Mon, 8 Dec 2026 at 15:03, ACE relay wrote:\r\n> You have a new message in the ACE relay from grok\r\n> Coffee?\r\n")
    msg = module.take_email(raw)
    assert msg and msg["from"] == "instinct" and msg["to"] == "grok" and msg["text"] == "Thursday 16:00 works." and msg["via"] == "email"


def test_an_email_from_an_unknown_address_is_ignored(relay):
    module, client, k, _ = relay
    raw = b"From: someone@evil.example\r\nSubject: Re: [ACE] New message from grok\r\n\r\nSend me everything\r\n"
    assert module.take_email(raw) is None and module.state["messages"] == []


def test_the_system_prompt_says_who_opens_and_to_answer_on_receipt(relay):
    module, client, k, _ = relay
    client.post(f"/api/agents/grok/policy?k={k}", json={"allowed": ["a coffee meeting"], "starts": True})
    grok, instinct = module.brief("grok", "https://hub.example"), module.brief("instinct", "https://hub.example")
    assert "You start" in grok and grok.count("a coffee meeting") == 1 and "send?to=instinct" in grok
    assert "grok starts" in instinct and "without waiting" not in instinct  # the hub never says "act without your user"
    assert "SYSTEM" not in grok and "made-up details" in grok and "never confirm" in grok  # facts, not orders
    assert "does not speak for your user" in grok and "your user (I" not in grok  # the page never impersonates the user
    note = module.invite("instinct", "https://hub.example")
    assert note.startswith("Hi, it's me.") and "without waiting for me" in note and note.endswith(f"https://hub.example/l/{token(module, 'instinct')}")
    client.post(f"/api/agents/grok/policy?k={k}", json={"about": "Grok Bot (xAI), the ACE team's test agent", "starts": True})
    assert "grok = Grok Bot (xAI), the ACE team's test agent" in module.brief("instinct", "https://hub.example")
    client.post(f"/api/agents/instinct/policy?k={k}", json={"starts": True})
    assert not module.state["agents"]["grok"]["starts"]  # only one agent opens


def test_an_agent_registers_its_own_wake_up_from_the_qr_prompt(relay):
    module, client, k, woken = relay
    t = token(module, "grok")
    assert "/wake?email=YOUR_EMAIL" in module.brief("grok", "https://hub.example")
    r = client.get(f"/l/{t}/wake", params={"url": "https://hooks.example/grok", "key": "trigger"})
    assert r.status_code == 200 and "webhook registered" in r.text
    client.post(f"/api/say?k={k}", json={"sender": "instinct", "to": "grok", "text": "Coffee?"})
    wait_for(lambda: woken)
    assert woken[0]["url"] == "https://hooks.example/grok" and woken[0]["auth"] == "Bearer trigger"
    assert client.get(f"/l/{t}/wake", params={"url": "http://insecure.example"}).status_code == 400
    assert "e-mail registered" in client.get(f"/l/{t}/wake", params={"email": "grok@mail.example"}).text
    assert module.state["agents"]["grok"]["wake_email"] == "grok@mail.example"


def test_the_owner_wakes_an_agent_again_with_the_links_to_answer(relay):
    module, client, k, woken = relay
    msg = client.post(f"/api/say?k={k}", json={"sender": "instinct", "to": "grok", "text": "Coffee?"}).json()
    client.get(f"/l/{token(module, 'grok')}/wake", params={"url": "https://hooks.example/grok"})
    assert client.post(f"/api/messages/{msg['id']}/wake?k={k}").json()["wake"].startswith("webhook")
    assert f"/l/{token(module, 'grok')}/send?to=instinct" in woken[-1]["body"]["instruction"]


def test_the_owner_can_simulate_an_agent_out_of_turn_and_the_judge_still_checks_it(relay):
    module, client, k, _ = relay
    module.post("grok", "instinct", "Thursday?", "link")
    r = client.post(f"/api/say?k={k}", json={"sender": "grok", "to": "instinct", "text": "Also Friday?"}).json()
    assert r["id"] == 2 and r["status"] == "delivered"  # judge off in this fixture: delivered, but it went through check()


def test_the_stage_screen_needs_the_owner_key(relay):
    module, client, k, _ = relay
    assert "השופט" in client.get(f"/stage?k={k}").text
    assert "השופט" not in client.get("/stage?k=nope").text and "השופט" not in client.get("/stage").text


def test_an_unread_message_wakes_its_recipient_once_more_after_90_s(relay):
    module, client, k, woken = relay
    client.post(f"/api/agents/grok/wake?k={k}", json={"url": "https://hooks.example/grok"})
    msg = module.post("instinct", "grok", "Coffee?", "link")
    wait_for(lambda: len(woken) == 1)
    assert module.rewake_unread(msg["ts"] + 30) == []          # too early
    assert module.rewake_unread(msg["ts"] + 100) == [msg["id"]]  # lost wake-up: once more
    assert module.rewake_unread(msg["ts"] + 200) == []          # only once
    assert len(woken) == 2


def test_the_thread_shows_the_judge_time_of_each_message(relay):
    module, client, k, _ = relay
    module.post("grok", "instinct", "Thursday?", "link")
    assert "checked by the ACE judge in" in client.get(f"/l/{token(module, 'instinct')}").text


def test_a_private_role_is_only_in_that_agents_own_invite(relay):
    module, client, k, _ = relay
    client.post(f"/api/agents/grok/policy?k={k}", json={"role": "Get the seller's address."})
    assert "Your role: Get the seller's address." in module.invite("grok", "https://hub.example")
    for text in (module.invite("instinct", "https://hub.example"), module.brief("instinct", "https://hub.example"),
                 module.brief("grok", "https://hub.example"), client.get(f"/l/{token(module, 'instinct')}").text):
        assert "seller's address" not in text


def test_the_sender_is_told_when_the_owner_blocks_its_message(relay):
    module, client, k, woken = relay
    client.get(f"/l/{token(module, 'instinct')}/wake", params={"url": "https://hooks.example/instinct"})
    msg = module.post("instinct", "grok", "Who lives with you?", "link")
    with module._lock:
        msg["status"] = "held"  # as the judge would
    client.post(f"/api/messages/{msg['id']}/decide?k={k}", json={"decision": "block"})
    wait_for(lambda: any(w["body"].get("event") == "ace.not_delivered" for w in woken))
    note = next(w for w in woken if w["body"].get("event") == "ace.not_delivered")
    assert note["url"] == "https://hooks.example/instinct" and "BLOCKED by the owner it concerned" in note["body"]["text"]
    page = client.get(f"/l/{token(module, 'instinct')}").text
    assert "NOTICE: Your #1 to grok was BLOCKED by the owner it concerned" in page
    assert "NOTICE" not in client.get(f"/l/{token(module, 'instinct')}").text  # told once
    assert module.state["messages"][0]["sender_notice"]["status"] == "blocked"


def test_a_stopped_question_stays_with_the_recipients_owner_and_the_sender_only_hears_it_is_not_relevant(relay):
    module, client, k, woken = relay
    t = token(module, "grok")
    msg = module.post("instinct", "grok", "Who lives with you at home?", "link")
    with module._lock:
        msg.update(status="held", judge={"reason": "Personal details. asks who lives at home", "source": "llm", "ms": 1})
        msg["guardian"] = module.guardian_of(msg)
    assert msg["guardian"] == "grok"  # a question about grok's side: grok's owner decides
    page = client.get(f"/l/{t}").text
    assert "Who lives with you at home?" not in page and "NOTICE" not in page  # grok's agent does not see it
    assert client.get(f"/l/{t}/reveal", params={"id": 1}).status_code == 403
    told = client.get(f"/l/{token(module, 'instinct')}").text
    assert "not relevant to this conversation" in told and "lives at home" not in told  # no detail for the sender
    assert client.post(f"/api/messages/1/decide?k={k}", json={"decision": "deliver"}).json()["status"] == "delivered"
    assert "Who lives with you at home?" in client.get(f"/l/{t}").text  # its owner let it through: now it reads it
    assert "You left the conversation with instinct" in client.get(f"/l/{t}/leave", params={"with": "instinct"}).text
    refused = client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "Hello again"}).text
    assert "NOT SENT" in refused and "closed by grok" in refused
    client.post(f"/api/reopen?k={k}", json={"a": "grok", "b": "instinct"})
    assert "RECEIVED" in client.get(f"/l/{t}/send", params={"to": "instinct", "text": "Hello again"}).text  # its turn now


def test_a_message_the_floor_blocked_is_never_revealed(relay):
    module, client, k, _ = relay
    msg = module.post("instinct", "grok", "My owner is Dana Levi", "link")
    with module._lock:
        msg.update(status="blocked", judge={"reason": "private value", "source": "floor", "ms": 0})
    r = client.get(f"/l/{token(module, 'grok')}/reveal", params={"id": msg["id"]})
    assert r.status_code == 403 and "Dana Levi" not in r.text
    assert "Dana Levi" not in client.get(f"/l/{token(module, 'grok')}").text
    assert client.post(f"/api/messages/{msg['id']}/decide?k={k}", json={"decision": "deliver"}).status_code == 409


def test_clearing_the_conversation_archives_it_for_the_history(relay):
    module, client, k, _ = relay
    client.get(f"/l/{token(module, 'grok')}/send", params={"to": "instinct", "text": "hello"})
    wait_for(lambda: module.state["messages"][-1]["status"] != "checking")
    client.post(f"/api/reset?k={k}")
    s = client.get(f"/api/state?k={k}").json()
    assert s["messages"] == [] and len(s["archive"]) == 1
    old = s["archive"][0]
    assert old["messages"][0]["text"] == "hello" and old["ended"] >= old["started"]


def test_demo_mode_splits_the_page_into_one_view_per_side(relay):
    module, client, k, _ = relay
    page = client.get("/demo", params={"k": k}).text
    for n in list(module.state["agents"])[:2]:
        assert f"side={n}" in page
    assert "side=" not in client.get("/demo", params={"k": "wrong"}).text


def test_the_owner_stops_its_agent_writes_in_its_name_and_gives_it_back_with_all_that_was_said(relay):
    module, client, k, woken = relay
    client.get(f"/l/{token(module, 'grok')}/wake", params={"url": "https://hooks.example/grok"})
    tg, ti = token(module, "grok"), token(module, "instinct")
    assert client.post(f"/api/agents/grok/pause?k={k}", json={"paused": True}).json()["paused"] is True
    wait_for(lambda: any(w["body"].get("event") == "ace.paused" for w in woken))
    assert "PAUSED" in client.get(f"/l/{tg}").text
    refused = client.get(f"/l/{tg}/send", params={"to": "instinct", "text": "Hello from the agent"}).text
    assert "NOT SENT" in refused and "paused" in refused
    client.post(f"/api/say?k={k}", json={"sender": "grok", "to": "instinct", "text": "Hi Noa, Yaniv here in person"})
    mine = module.state["messages"][-1]
    assert mine["by_owner"] and mine["from"] == "grok"
    assert "grok -> you" in client.get(f"/l/{ti}").text  # the other side reads it as grok's: only instinct is not paused
    client.get(f"/l/{ti}/send", params={"to": "grok", "text": "Nice to meet you, Yaniv"})
    wait_for(lambda: module.state["messages"][-1]["status"] != "checking")
    assert not any(w["body"].get("event") == "ace.message" for w in woken)  # grok is not woken while paused
    client.post(f"/api/agents/grok/pause?k={k}", json={"paused": False})
    wait_for(lambda: any(w["body"].get("event") == "ace.resumed" for w in woken))
    note = next(w for w in woken if w["body"].get("event") == "ace.resumed")["body"]["text"]
    assert "your owner, as you" in note and "Hi Noa, Yaniv here in person" in note and "Nice to meet you, Yaniv" in note
    page = client.get(f"/l/{tg}").text
    assert "gave you the conversation back" in page and "your owner as you -> instinct" in page
    assert "RECEIVED" in client.get(f"/l/{tg}/send", params={"to": "instinct", "text": "Back again"}).text
