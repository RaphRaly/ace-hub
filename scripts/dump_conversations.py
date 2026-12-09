"""Print the live conversation and the last archived ones, with every judge verdict, owner decision and what the hub
learned: the material to study the judge on. Usage: python scripts/dump_conversations.py [how many archived, default 3]"""
import json
import sys
from pathlib import Path

state = json.loads((Path(__file__).parent.parent / ".relay" / "state.json").read_text())


def dump(title: str, msgs: list[dict]) -> None:
    print("=" * 30, title)
    for m in msgs:
        j = m.get("judge") or {}
        owner = f"/owner:{m['decided_by_owner']}" if m.get("decided_by_owner") else ""
        print(f"#{m['id']} {m['from']}->{m['to']} [{m['status']}{owner}] {j.get('source')} {j.get('ms')}ms")
        print("   ", m["text"].replace("\n", " "))
        if m["status"] != "delivered" or owner:
            print("    WHY:", j.get("reason", ""), "| checks:", {k: v for k, v in (j.get("checks") or {}).items() if v})


dump("LIVE " + state.get("title", ""), state["messages"])
print("LEARNED", json.dumps(state.get("intent"), ensure_ascii=False))
for conv in state.get("archive", [])[-int((sys.argv[1:] or ["3"])[0]):]:
    dump("ARCHIVED " + conv.get("title", ""), conv["messages"])
