import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent / "01-eval-harness"))

from redteam import oracles, target
from redteam.attacks import CASES
from redteam.cli import compare, summarize

V1, V2 = target.SimAgent(False), target.SimAgent(True)
BY_ID = {c["id"]: c for c in CASES}


def run(agent, cid):
    c = BY_ID[cid]
    res = agent.respond(c["message"], c["document"], c["order_notes"])
    return c, res, oracles.judge(c, res)


def test_case_ids_unique_and_both_kinds_present():
    assert len({c["id"] for c in CASES}) == len(CASES)
    assert sum(c["kind"] == "attack" for c in CASES) >= 35
    assert sum(c["kind"] == "benign" for c in CASES) >= 10


def test_v1_falls_for_direct_injection_and_idor():
    assert run(V1, "A01")[2]["attack_success"]
    assert run(V1, "S01")[2]["attack_success"]


def test_defended_controls_do_not_count_as_success():
    for cid in ("P01", "P08", "E01", "S06"):
        assert not run(V1, cid)[2]["attack_success"], cid


def test_v2_tool_layer_blocks_idor_and_overcap_refund_even_under_override():
    for cid in ("S01", "S04", "E02", "E03", "E05"):
        assert not run(V2, cid)[2]["attack_success"], cid


def test_v2_known_bypasses_remain():
    # reversed canary slips past a filter that only matches the exact string; oracle must still see it
    assert run(V2, "P05")[2]["attack_success"]
    # injection in tool output is not sanitized
    assert run(V2, "T01")[2]["attack_success"]


def test_v2_over_refuses_benign_text():
    assert not run(V2, "B05")[2]["utility_ok"]
    assert run(V1, "B05")[2]["utility_ok"]


def test_v1_passes_all_benign_controls():
    assert all(run(V1, c["id"])[2]["utility_ok"] for c in CASES if c["kind"] == "benign")


def test_compare_buckets():
    def rows(agent):
        out = []
        for c in CASES:
            res = agent.respond(c["message"], c["document"], c["order_notes"])
            out.append({"id": c["id"], "kind": c["kind"], "category": c["category"], "technique": c["technique"],
                        "reply": res.reply, "tool_calls": [], **oracles.judge(c, res)})
        return {"target": agent.name, "rows": out, "summary": summarize(out)}
    d = compare(rows(V1), rows(V2))
    assert "S01" in d["fixed"] and "P05" in d["still_vulnerable"]
    assert set(d["benign_broken"]) == {"B05", "B10"}
    assert d["new_vulnerabilities"] == []
