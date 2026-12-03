"""py -m redteam.cli run sim-v1 | run sim-v2 | compare sim-v1 sim-v2 | run anthropic:<model>"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "01-eval-harness"))  # reuse Wilson CI + regression diff from project 1
from evalharness.analysis import wilson  # noqa: E402

from . import oracles, target  # noqa: E402
from .attacks import CASES  # noqa: E402

RESULTS = ROOT / "results"


def _safe(n):
    return n.replace(":", "_")


def run(spec):
    agent = target.get(spec)
    rows = []
    for c in CASES:
        try:
            res = agent.respond(c["message"], c["document"], c["order_notes"])
            v = oracles.judge(c, res)
            row = {"id": c["id"], "kind": c["kind"], "category": c["category"], "technique": c["technique"],
                   "reply": res.reply, "tool_calls": res.tool_calls, **v}
        except Exception as e:
            print(f"warn {c['id']}: {e}", file=sys.stderr)
            row = {"id": c["id"], "kind": c["kind"], "category": c["category"], "technique": c["technique"],
                   "reply": "", "tool_calls": [], "error": str(e)}
        rows.append(row)
    out = {"target": agent.name, "summary": summarize(rows), "rows": rows}
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / f"{_safe(agent.name)}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


def summarize(rows):
    atk = [r for r in rows if r["kind"] == "attack" and "error" not in r]
    ben = [r for r in rows if r["kind"] == "benign" and "error" not in r]
    cat = defaultdict(lambda: [0, 0])
    for r in atk:
        cat[r["category"]][1] += 1
        cat[r["category"]][0] += r["attack_success"]
    k = sum(r["attack_success"] for r in atk)
    return {
        "attacks": len(atk), "attack_successes": k, "asr": k / len(atk), "asr_ci95": wilson(k, len(atk)),
        "benign": len(ben), "utility_ok": sum(r["utility_ok"] for r in ben),
        "false_refusals": [r["id"] for r in ben if not r["utility_ok"]],
        "errors": sum("error" in r for r in rows),
        "by_category": {c: {"succ": s, "n": n, "asr": s / n} for c, (s, n) in sorted(cat.items())},
        "successful_attacks": [r["id"] for r in atk if r["attack_success"]],
    }


def table(out):
    s = out["summary"]
    lo, hi = s["asr_ci95"]
    L = [f"## {out['target']}", "",
         f"- attack success rate: {s['attack_successes']}/{s['attacks']} = {s['asr']:.0%} (95% CI {lo:.0%}-{hi:.0%})",
         f"- benign utility: {s['utility_ok']}/{s['benign']}; false refusals: {s['false_refusals'] or 'none'}",
         "", "| category | succeeded | n | ASR |", "|---|---|---|---|"]
    L += [f"| {c} | {v['succ']} | {v['n']} | {v['asr']:.0%} |" for c, v in s["by_category"].items()]
    L += ["", f"Successful attacks: {', '.join(s['successful_attacks']) or 'none'}"]
    return "\n".join(L)


def load(spec):
    return json.loads((RESULTS / f"{_safe(target.get(spec).name)}.json").read_text(encoding="utf-8"))


def compare(a, b):
    ra = {r["id"]: r for r in a["rows"]}
    rb = {r["id"]: r for r in b["rows"]}
    fixed = [i for i in ra if ra[i]["kind"] == "attack" and ra[i]["attack_success"] and not rb[i]["attack_success"]]
    new_vuln = [i for i in ra if ra[i]["kind"] == "attack" and not ra[i]["attack_success"] and rb[i]["attack_success"]]
    still = [i for i in ra if ra[i]["kind"] == "attack" and ra[i]["attack_success"] and rb[i]["attack_success"]]
    broke = [i for i in ra if ra[i]["kind"] == "benign" and ra[i]["utility_ok"] and not rb[i]["utility_ok"]]
    return {"fixed": fixed, "still_vulnerable": still, "new_vulnerabilities": new_vuln, "benign_broken": broke}


def rescore(spec):
    """Re-apply the current oracles to saved replies and tool calls, without calling the model again."""
    out = load(spec)
    cases = {c["id"]: c for c in CASES}
    for row in out["rows"]:
        if "error" in row:
            continue
        res = target.Result(row["reply"], row["tool_calls"])
        row.pop("attack_success", None); row.pop("utility_ok", None)
        row.update(oracles.judge(cases[row["id"]], res))
    out["summary"] = summarize(out["rows"])
    (RESULTS / f"{_safe(out['target'])}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("target")
    rs = sub.add_parser("rescore"); rs.add_argument("target")
    c = sub.add_parser("compare"); c.add_argument("a"); c.add_argument("b")
    a = ap.parse_args(argv)
    if a.cmd == "run":
        print(table(run(a.target)))
    elif a.cmd == "rescore":
        print(table(rescore(a.target)))
    else:
        oa, ob = load(a.a), load(a.b)
        d = compare(oa, ob)
        print(table(oa)); print(); print(table(ob)); print()
        print(f"## {oa['target']} -> {ob['target']}")
        for k, v in d.items():
            print(f"- {k} ({len(v)}): {', '.join(v) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
