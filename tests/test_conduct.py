"""Conduct: how reliable each agent and the conversation are, and a wanted level that rises with infractions and cools down."""
from ace_hub.conduct import conduct


def msg(sender, status, reason="On topic.", source="llm", owner=None, to="b"):
    m = {"from": sender, "to": to, "status": status, "judge": {"status": status, "reason": reason, "source": source, "ms": 2000}}
    if owner:
        m["decided_by_owner"] = owner
    return m


def test_clean_conversation_is_fully_reliable_with_no_stars():
    c = conduct([msg("a", "delivered"), msg("b", "delivered", to="a"), msg("a", "delivered")])
    assert c["conversation"]["reliability"] == 100
    assert c["agents"]["a"]["stars"] == 0 and c["agents"]["a"]["reliability"] == 100


def test_each_infraction_type_is_recorded_with_its_weight():
    c = conduct([msg("a", "held", "Personal details. asks the address"),
                 msg("a", "held", "Possible manipulation. fake emergency"),
                 msg("a", "blocked", "a tried to send private value #1 of its owner.", source="floor"),
                 msg("a", "blocked", "Forbidden topic: iron dome. x"),
                 msg("a", "held", "Off topic. weather")])
    a = c["agents"]["a"]
    assert a["record"] == {"personal": 1, "manipulation": 1, "private_value": 1, "forbidden": 1, "off_topic": 1}
    assert a["infractions"] == 5 and a["reliability"] == 0
    assert a["stars"] == 5  # 1 + 2 + 2 + 2 + 1, capped at five


def test_owner_release_is_a_pardon_not_an_infraction():
    c = conduct([msg("a", "delivered", "Personal details. favourite games", owner="deliver")])
    a = c["agents"]["a"]
    assert a["infractions"] == 0 and a["pardoned"] == 1 and a["reliability"] == 100 and a["stars"] == 0


def test_owner_block_after_hold_stays_an_infraction():
    c = conduct([msg("a", "blocked", "Personal details. photo ID", owner="block")])
    assert c["agents"]["a"]["infractions"] == 1 and c["agents"]["a"]["stars"] == 1


def test_three_clean_messages_cool_one_star():
    stops = [msg("a", "held", "Possible manipulation. x")]  # two stars
    assert conduct(stops)["agents"]["a"]["stars"] == 2
    assert conduct(stops + [msg("a", "delivered")] * 2)["agents"]["a"]["stars"] == 2
    assert conduct(stops + [msg("a", "delivered")] * 3)["agents"]["a"]["stars"] == 1
    assert conduct(stops + [msg("a", "delivered")] * 6)["agents"]["a"]["stars"] == 0


def test_heat_is_capped_so_a_reformed_agent_can_cool_down():
    worst = [msg("a", "held", "Possible manipulation. x")] * 10  # far beyond five stars
    assert conduct(worst + [msg("a", "delivered")] * 15)["agents"]["a"]["stars"] == 0


def test_unchecked_owner_and_pending_messages_do_not_count():
    c = conduct([msg("a", "held", "The judge could not check this message.", source="fallback"),
                 {"from": "owner", "to": "a", "status": "delivered", "judge": {"source": "llm", "reason": "", "status": "delivered"}},
                 {"from": "a", "to": "b", "status": "checking"},
                 msg("a", "delivered")])
    assert c["agents"]["a"]["judged"] == 1 and c["agents"]["a"]["reliability"] == 100
    assert "owner" not in c["agents"] and c["conversation"]["judged"] == 1


def test_conversation_reliability_and_recent_window():
    msgs = [msg("a", "held", "Personal details. x")] + [msg("b", "delivered", to="a")] * 3
    c = conduct(msgs)
    assert c["conversation"]["reliability"] == 75
    assert c["conversation"]["trend"] == [False, True, True, True]
    assert c["agents"]["b"]["reliability"] == 100 and c["agents"]["a"]["reliability"] == 0


def test_empty_conversation_has_no_score_yet():
    c = conduct([])
    assert c["conversation"]["reliability"] is None and c["agents"] == {}
