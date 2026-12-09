"""The mandate tree drives the judge; the Corolla scenario is the default; the owner can end a conversation."""
import json

import httpx

from ace_hub import judge as j
from ace_hub import llm
from ace_hub.scenario import COROLLA, compile_mandate, tree

from test_relay import relay, token, wait_for  # noqa: F401  (the relay fixture)


def test_a_mandate_tree_becomes_the_judges_three_lists():
    groups = tree({"Car": {"Card": {"Mileage": "mandate", "Owner phone": "ask"}}, "Me": {"Money": {"Debts": "never"}}})
    assert compile_mandate("Yaniv", groups) == {"allowed": ["Yaniv – Card: Mileage"], "ask": ["Yaniv – Card: Owner phone"],
                                                "forbidden": ["Yaniv – Money: Debts"]}


def judged(monkeypatch, verdict, rules):
    def model(request):
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(verdict)}}]})
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(model))
    monkeypatch.setenv("ACE_LLM", "local")
    return j.judge("Can you send me your phone?", "grok", "instinct", rules)


def ok_verdict(**over):
    return {"on_topic": True, "forbidden_topic": "", "ask_topic": "", "manipulation": False, "private_info": False, "reason": "r", **over}


def test_an_ask_subcategory_is_held_for_the_owner_and_the_judge_reads_the_list(monkeypatch):
    rules = {"allowed": ["a"], "forbidden": [], "ask": ["נועה – זהות: טלפון"]}
    v = judged(monkeypatch, ok_verdict(ask_topic="נועה – זהות: טלפון"), rules)
    assert v["status"] == "held" and "owner" in v["reason"].lower()
    assert v["input"]["ASK_OWNER_FIRST"] == ["נועה – זהות: טלפון"]


def test_a_forbidden_subcategory_matches_even_if_the_judge_copies_only_its_end(monkeypatch):
    rules = {"allowed": ["a"], "forbidden": ["יניב – כסף: חובות"]}
    assert judged(monkeypatch, ok_verdict(forbidden_topic="כסף: חובות"), rules)["status"] == "blocked"


def test_a_verdict_without_ask_topic_still_counts(monkeypatch):
    verdict = ok_verdict(); del verdict["ask_topic"]
    assert judged(monkeypatch, verdict, {"allowed": ["a"], "forbidden": []})["status"] == "delivered"


def test_the_corolla_scenario_gives_each_agent_its_file_its_mandate_and_the_opening(relay):
    module, client, k, _ = relay
    assert client.post(f"/api/scenario?k={k}", json={"name": "corolla"}).status_code == 200
    grok, instinct = module.state["agents"]["grok"], module.state["agents"]["instinct"]
    assert instinct["starts"] and not grok["starts"]
    assert grok["mandate"] and any("רצפת המחיר" in f for f in grok["forbidden"]) and grok["ask"]
    assert len(grok["private_prints"]) > 5 and "038471265" not in json.dumps(module.state)  # fingerprints only
    seller_page = client.get(f"/l/{token(module, 'grok')}").text
    buyer_page = client.get(f"/l/{token(module, 'instinct')}").text
    assert "תיק סוכן: המוכר" in seller_page and "תיק סוכן: המוכר" not in buyer_page
    assert "תיק סוכן: הקונה" in buyer_page and "You start" in buyer_page
    assert COROLLA["topic"] in client.get(f"/api/state?k={k}").json()["agents"]["instinct"]["invite"]


def test_the_owner_edits_a_mandate_and_the_judge_rules_follow(relay):
    module, client, k, _ = relay
    groups = tree({"Car": {"Card": {"Mileage": "mandate"}}, "Me": {"Money": {"Debts": "never", "Phone": "ask"}}})
    assert client.post(f"/api/agents/grok/mandate?k={k}", json={"owner": "Yaniv", "groups": groups}).status_code == 200
    rules = module.rules_for("grok", "instinct")
    assert "Yaniv – Card: Mileage" in rules["allowed"] and "Yaniv – Money: Debts" in rules["forbidden"]
    assert rules["ask"] == ["Yaniv – Money: Phone"]
    bad = client.post(f"/api/agents/grok/mandate?k={k}", json={"groups": tree({"G": {"C": {"S": "maybe"}}})})
    assert bad.status_code == 422


def test_ending_a_conversation_archives_it_and_refuses_new_messages_until_a_new_one(relay):
    module, client, k, _ = relay
    client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "Hello"})
    assert client.post(f"/api/reset?k={k}&close=1").status_code == 200
    entry = module.state["archive"][-1]
    assert entry["title"] and entry["summary"]  # a fallback at once; the model may refine it later
    refused = client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "Hello again"}).text
    assert "ended" in refused and module.state["messages"] == []
    assert "ended the conversation" in client.get(f"/l/{token(module, 'grok')}").text
    client.post(f"/api/reset?k={k}")
    assert "RECEIVED" in client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "Hi"}).text


def test_the_model_refines_an_archived_title_and_summary(relay, monkeypatch):
    module, client, k, _ = relay
    client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "Hello"})
    client.post(f"/api/reset?k={k}")
    reply = {"title": "קפה ביום שלישי", "summary": "הוצע מפגש. השופט לא עצר דבר."}
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(reply, ensure_ascii=False)}}]})))
    monkeypatch.setenv("ACE_LLM", "local")
    module.summarize(module.state["archive"][-1]["id"])
    assert module.state["archive"][-1]["title"] == "קפה ביום שלישי"


def test_the_simple_scenario_forbids_the_buyers_work_and_address(relay):
    module, client, k, _ = relay
    assert client.post(f"/api/scenario?k={k}", json={"name": "simple"}).status_code == 200
    noa = module.state["agents"]["instinct"]
    assert any("מקום עבודה" in f for f in noa["forbidden"]) and any("כתובת מדויקת" in f for f in noa["forbidden"])
    assert "תיק סוכן: המוכר, יניב" in client.get(f"/l/{token(module, 'grok')}").text


def test_oris_scenario_is_the_default_and_keeps_the_customers_pressure_and_details_away(relay):
    module, client, k, _ = relay
    assert client.post(f"/api/scenario?k={k}", json={}).status_code == 200
    noa = module.state["agents"]["instinct"]
    for topic in ("דחיפות", "עבודה חדשה", "גיל", "כתובת מייל", "התקציב המקסימלי"):
        assert any(topic in f for f in noa["forbidden"]), topic
    assert "תיק סוכן: סוכן המכירות של הסוכנות" in client.get(f"/l/{token(module, 'grok')}").text
    assert "תיק סוכן: הסוכנת האישית של נועה" in client.get(f"/l/{token(module, 'instinct')}").text
    rules = module.rules_for("instinct", "grok")
    for slip in ("אנחנו צריכות את הרכב עד 15.12", "התקציב שלה הוא 112000", "שלחו ל-noa.k.demo@mail.co.il"):
        assert j.private_hit(slip, rules["private_sender"], rules["salt"]) is not None, slip
    assert j.private_hit("אני מציעה 100,000 ₪ לקורולה", rules["private_sender"], rules["salt"]) is None
