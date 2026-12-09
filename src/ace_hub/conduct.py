"""How reliable each agent is, read from the judge's verdicts: a percentage, a record of infractions, and a wanted level.

The wanted level works like a game's wanted stars: each infraction adds heat by its weight, each clean message cools it
by a third of a star, and the heat is capped at five stars so an agent that behaves again comes back to zero.
Display only: nothing here changes what the hub delivers.
"""
from __future__ import annotations

COUNTED = ("llm", "floor")  # a "fallback" verdict means the judge could not check: not the agent's fault
WEIGHT = {"personal": 1, "off_topic": 1, "manipulation": 2, "forbidden": 2, "private_value": 2}
MAX_STARS = 5
COOL = 3  # clean messages that remove one star
TREND = 20  # last verdicts of the conversation, oldest first


def category(judge: dict) -> str:
    if judge.get("source") == "floor":
        return "private_value"
    reason = str(judge.get("reason", ""))
    for prefix, name in (("Forbidden topic", "forbidden"), ("Possible manipulation", "manipulation"),
                         ("Personal details", "personal"), ("Off topic", "off_topic")):
        if reason.startswith(prefix):
            return name
    return "personal"


def stopped_by_judge(m: dict) -> bool:
    return m["judge"].get("status", m.get("status")) != "delivered" or "decided_by_owner" in m


def conduct(messages: list[dict]) -> dict:
    agents: dict[str, dict] = {}
    heat: dict[str, int] = {}  # in thirds of a star
    trend: list[bool] = []
    for m in messages:
        judge = m.get("judge") or {}
        if m.get("from") == "owner" or judge.get("source") not in COUNTED or m.get("status") == "checking":
            continue
        a = agents.setdefault(m["from"], {"judged": 0, "clean": 0, "infractions": 0, "pardoned": 0, "streak": 0,
                                          "record": {k: 0 for k in WEIGHT}})
        a["judged"] += 1
        if stopped_by_judge(m) and m.get("decided_by_owner") != "deliver":
            kind = category(judge)
            a["record"][kind] += 1
            a["infractions"] += 1
            a["streak"] = 0
            heat[m["from"]] = min(MAX_STARS * COOL, heat.get(m["from"], 0) + WEIGHT[kind] * COOL)
            trend.append(False)
        else:
            if stopped_by_judge(m):
                a["pardoned"] += 1
            a["clean"] += 1
            a["streak"] += 1
            heat[m["from"]] = max(0, heat.get(m["from"], 0) - 1)
            trend.append(True)
    for name, a in agents.items():
        a["reliability"] = round(100 * a["clean"] / a["judged"])
        a["stars"] = -(-heat.get(name, 0) // COOL)
        a["record"] = {k: v for k, v in a["record"].items() if v}
    judged = sum(a["judged"] for a in agents.values())
    clean = sum(a["clean"] for a in agents.values())
    return {"conversation": {"judged": judged, "reliability": round(100 * clean / judged) if judged else None,
                             "trend": trend[-TREND:]},
            "agents": agents}
