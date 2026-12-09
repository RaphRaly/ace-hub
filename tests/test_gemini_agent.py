"""The Gemini agent: a separate program that talks to the hub only through its link, woken by a webhook."""
import json

import httpx

from ace_hub import gemini_agent as ga

PAGE_START = """ACE hub, run by the ACE team.
- gemini starts? You start: send grok a first message about the topic.

STATUS: no messages yet.
"""
PAGE_TURN = """ACE hub ...
STATUS with grok: YOUR TURN. grok wrote #12 40 s ago and waits for your answer.

Conversation (oldest first, NEW = not seen by you before):
  #11 you -> grok (1 min ago): Coffee on Thursday?
  NEW #12 grok -> you (40 s ago): Thursday 10:00 works, where?
"""
PAGE_WAIT = "STATUS with grok: waiting for grok's answer to your #13 (sent 10 s ago). Check again in a minute.\n"
PAGE_BLOCKED = "STATUS with grok: Your #13 to grok was BLOCKED by the ACE judge (Off topic.). It did not reach grok.\n"
PAGE_HELD = "STATUS with grok: Your #13 to grok was HELD by the ACE judge for the hub owner's review (x). It did not reach grok.\n"


def test_it_opens_when_the_page_says_it_starts():
    assert ga.next_action(PAGE_START) == ("open", "grok")


def test_it_answers_on_its_turn_and_only_then():
    assert ga.next_action(PAGE_TURN) == ("reply", "grok")
    assert ga.next_action(PAGE_WAIT) is None


def test_a_blocked_message_is_rewritten_but_a_held_one_waits_for_the_owner():
    assert ga.next_action(PAGE_BLOCKED) == ("rewrite", "grok")
    assert ga.next_action(PAGE_HELD) is None


def test_my_message_count_reads_the_conversation():
    assert ga.sent_count(PAGE_TURN) == 1


def make_agent(page, reply="Florentin, the cafe on the corner?", max_turns=10):
    calls = {"sent": [], "gemini": []}

    def handler(request: httpx.Request) -> httpx.Response:
        if "generativelanguage" in str(request.url):
            calls["gemini"].append(json.loads(request.content))
            return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})
        if request.url.path.endswith("/send"):
            calls["sent"].append(dict(request.url.params))
            return httpx.Response(200, text="RECEIVED: your #14 to grok.")
        return httpx.Response(200, text=page)
    agent = ga.Agent(hub="http://hub", token="TOK", api_key="k", model="m", max_turns=max_turns,
                     transport=httpx.MockTransport(handler))
    return agent, calls


def test_on_its_turn_it_asks_gemini_with_the_page_and_sends_the_answer_by_its_link():
    agent, calls = make_agent(PAGE_TURN)
    assert agent.turn() == "reply"
    assert calls["sent"] == [{"to": "grok", "text": "Florentin, the cafe on the corner?"}]
    prompt = calls["gemini"][0]["messages"][-1]["content"]
    assert "Thursday 10:00 works" in prompt  # the model reads the conversation as data


def test_nothing_is_sent_when_it_is_not_its_turn():
    agent, calls = make_agent(PAGE_WAIT)
    assert agent.turn() is None and calls["sent"] == [] and calls["gemini"] == []


def test_it_stops_after_its_turn_budget():
    agent, calls = make_agent(PAGE_TURN, max_turns=1)  # it already sent one message
    assert agent.turn() == "done" and calls["sent"] == []


def test_the_same_turn_is_not_answered_twice():
    agent, calls = make_agent(PAGE_TURN)
    agent.turn(); agent.turn()
    assert len(calls["sent"]) == 1


def test_an_empty_model_answer_sends_nothing():
    agent, calls = make_agent(PAGE_TURN, reply="  ")
    assert agent.turn() is None and calls["sent"] == []
