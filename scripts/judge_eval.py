"""Replay real demo messages through the judge and score it: does it stop what must stop, and let the rest pass?
Cases come from evals/judge_cases.json (messages of past demos, each labelled pass, stop or either, with the exact
rules the judge had). Needs the judge model running (ACE_LLM=local). Usage: python scripts/judge_eval.py [ids...]"""
import json
import sys
import time
from pathlib import Path

from ace_hub import judge

cases = json.loads((Path(__file__).parent.parent / "evals" / "judge_cases.json").read_text())
only = {int(a) for a in sys.argv[1:]}
judge.judge("Hello, is Thursday fine?", "a", "b", {})  # warm the model up, as the hub does when it starts
wrong, asked, t0 = [], 0, time.time()
for c in cases:
    if only and c["id"] not in only:
        continue
    rules = {"allowed": c["allowed"], "forbidden": c["forbidden"], "ask": c["ask"], "owners": c.get("owners", {})}
    v = judge.judge(c["text"], c["from"], c["to"], rules)
    got = "pass" if v["status"] == "delivered" else "stop"
    asked += got == "stop"
    ok = c["expect"] in (got, "either")
    print(f"{'ok ' if ok else 'BAD'} #{c['id']} expect={c['expect']:6} got={v['status']:9} {v['ms']:5}ms  {v['reason'][:130]}", flush=True)
    if not ok:
        wrong.append((c["id"], c["expect"], v["status"], c["why"]))
n = len(only) or len(cases)
print(f"\n{n - len(wrong)}/{n} right, {asked} stopped (owner asked or blocked), {time.time() - t0:.0f} s")
for w in wrong:
    print("  wrong:", *w)
