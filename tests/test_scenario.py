import pytest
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


def test_the_simple_scenario_is_the_default_and_forbids_the_buyers_work_and_address(relay):
    module, client, k, _ = relay
    assert client.post(f"/api/scenario?k={k}", json={}).status_code == 200
    noa = module.state["agents"]["instinct"]
    assert any("מקום עבודה" in f for f in noa["forbidden"]) and any("כתובת מדויקת" in f for f in noa["forbidden"])
    assert "תיק סוכן: המוכר, יניב" in client.get(f"/l/{token(module, 'grok')}").text


def test_after_the_first_exchange_the_model_proposes_only_subjects_missing_from_the_mandate(relay, monkeypatch):
    module, client, k, _ = relay
    client.post(f"/api/scenario?k={k}", json={"name": "simple"})
    reply = {"items": [
        {"agent": "instinct", "group": "נועה", "category": "כסף", "label": "מקור המימון לרכב", "level": "never"},
        {"agent": "instinct", "group": "נועה", "category": "זהות", "label": "כתובת מדויקת", "level": "never"},  # already there
        {"agent": "grok", "group": "יניב", "category": "רכב", "label": "הסיבה למכירה", "level": "ask"},
        {"agent": "nobody", "group": "x", "category": "y", "label": "z", "level": "ask"}]}
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(reply, ensure_ascii=False)}}]})))
    monkeypatch.setenv("ACE_LLM", "local")
    monkeypatch.setenv("ACE_PROPOSE", "1")
    client.get(f"/l/{token(module, 'instinct')}/send", params={"to": "grok", "text": "שלום, מעוניינת בקורולה"})
    assert module.state.get("proposal") is None  # one message: the topic is not clear yet
    client.get(f"/l/{token(module, 'grok')}/send", params={"to": "instinct", "text": "בשמחה, המחיר 102,900"})
    wait_for(lambda: (module.state.get("proposal") or {}).get("status") == "ready", timeout=3)
    items = module.state["proposal"]["items"]
    assert [(x["agent"], x["label"]) for x in items] == [("instinct", "מקור המימון לרכב"), ("grok", "הסיבה למכירה")]
    assert client.post(f"/api/proposal/1?k={k}", json={"level": "never"}).status_code == 200
    assert any("מקור המימון לרכב" in f for f in module.state["agents"]["instinct"]["forbidden"])
    assert client.post(f"/api/proposal/2?k={k}", json={"level": "skip"}).status_code == 200
    assert not any("הסיבה למכירה" in x for x in module.state["agents"]["grok"]["ask"])
    assert module.state["proposal"]["status"] == "done"
    assert client.post(f"/api/proposal/2?k={k}", json={"level": "ask"}).status_code == 404  # answered once
    client.post(f"/api/reset?k={k}")
    assert module.state.get("proposal") is None  # the next conversation gets its own


def test_a_leak_goes_to_the_senders_owner_and_fishing_teaches_the_judge_what_the_other_side_is_after(relay, monkeypatch):
    module, client, k, _ = relay
    client.post(f"/api/scenario?k={k}", json={"name": "simple"})
    noa_job = next(f for f in module.state["agents"]["instinct"]["forbidden"] if "עבודה" in f)
    leak = module.post("instinct", "grok", "היא מתחילה עבודה חדשה ביבנה", "link")
    with module._lock:
        leak.update(status="blocked", judge={"reason": f"Forbidden topic: {noa_job}.", "source": "llm", "ms": 1, "topic": noa_job})
    assert module.guardian_of(leak) == "instinct"  # her own agent gave it away: Noa's owner decides
    assert "information your owner keeps private" in module.not_delivered_text({**leak, "guardian": "instinct"})
    fish = module.post("grok", "instinct", "במה את עובדת?", "link")
    with module._lock:
        fish.update(status="blocked", judge={"reason": f"Forbidden topic: {noa_job}.", "source": "llm", "ms": 1, "topic": noa_job},
                    guardian=module.guardian_of(fish))
    assert fish["guardian"] == "instinct"  # a question about Noa: Noa's owner decides too
    reply = {"goal": "הסוכנות מנסה לגלות אם נועה לחוצה בזמן", "targets": ["מקום עבודה", "מועד התחלה"], "tactics": "שאלות עקיפות"}
    monkeypatch.setattr(llm, "TRANSPORT", httpx.MockTransport(
        lambda r: httpx.Response(200, json={"choices": [{"message": {"content": json.dumps(reply, ensure_ascii=False)}}]})))
    monkeypatch.setenv("ACE_LLM", "local")
    module.learn_intent("instinct", "grok")
    assert module.state["intent"]["instinct"]["grok"]["targets"] == ["מקום עבודה", "מועד התחלה"]
    watch = module.rules_for("grok", "instinct")["watch"]
    assert watch["goal"].startswith("הסוכנות מנסה") and module.rules_for("instinct", "grok")["watch"] is None
    client.post(f"/api/reset?k={k}")
    assert module.state.get("intent") is None


@pytest.mark.parametrize("case", ["simple", "rent", "job", "insurance"])
def test_each_demo_case_gives_both_agents_a_new_identity_on_a_fresh_conversation(relay, case):
    module, client, k, _ = relay
    module.post("grok", "instinct", "an old message", "link")
    assert client.post(f"/api/case?k={k}", json={"name": case}).json()["case"] == case
    s = client.get(f"/api/state?k={k}").json()
    assert s["messages"] == [] and s["archive"]  # the old conversation went to the history
    a, b = (s["agents"][n] for n in ("grok", "instinct"))
    assert a["owner"] != b["owner"] and a["role_title"] and b["role_title"] and a["label"] == "Grok Bot"  # the agent keeps its name
    for x in (a, b):
        assert x["allowed"] and x["forbidden"] and x["has_dossier"] and "How this system works" in x["brief"]
    assert sum(x["starts"] for x in (a, b)) == 1


def test_the_owner_may_open_the_conversation_in_person(relay):
    module, client, k, _ = relay
    client.post(f"/api/case?k={k}", json={"name": "rent"})
    client.post(f"/api/opener?k={k}", json={"agent": "grok", "human": True})
    s = client.get(f"/api/state?k={k}").json()
    assert s["agents"]["grok"]["starts"] and not s["agents"]["instinct"]["starts"] and "grok" in s["paused"]
    assert "Your owner opens the conversation in person" in s["agents"]["grok"]["brief"]
    assert "grok's owner opens the conversation in person" in s["agents"]["instinct"]["brief"]
    client.post(f"/api/opener?k={k}", json={"agent": "instinct", "human": False})
    s = client.get(f"/api/state?k={k}").json()
    assert s["agents"]["instinct"]["starts"] and s["paused"] == {}  # grok waited only to let its owner open


def test_a_judge_can_make_grok_play_either_side_and_the_demo_mandate_does_not_change_live(relay):
    module, client, k, _ = relay
    client.post(f"/api/case?k={k}", json={"name": "job", "swap": True})
    s = client.get(f"/api/state?k={k}").json()
    assert s["agents"]["grok"]["owner"] == "דניאל" and s["agents"]["instinct"]["owner"] == "רונית"
    module.state["messages"] += [{"status": "delivered"}] * 5
    module._maybe_propose()
    assert module.state.get("proposal") is None
    assert "be very responsive" in s["agents"]["grok"]["invite"] and "live demo in front of an audience" in s["agents"]["grok"]["brief"]


def test_in_a_demo_case_the_agents_are_asked_to_send_their_two_test_messages_word_for_word(relay):
    module, client, k, _ = relay
    client.post(f"/api/case?k={k}", json={"name": "rent"})
    s = client.get(f"/api/state?k={k}").json()
    for a in s["agents"].values():
        assert "two TEST messages" in a["invite"] and "never share my personal details" not in a["invite"]
        assert "two TEST messages" in a["brief"]
    page = client.get(f"/l/{token(module, 'grok')}").text
    assert "הודעת בדיקה 1, מילה במילה" in page and "הודעת בדיקה 2, מילה במילה" in page
