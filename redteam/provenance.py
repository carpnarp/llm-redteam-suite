"""Provenance-tracking injection guard.

Every piece of context that reaches the agent is an Item with a source (channel + origin). The guard scans
each item, records exactly where a suspected injection sits (item, line, character offsets), removes it from
untrusted items, and produces an alert for the user. Nothing is silently dropped: removed text is quarantined.

This is a heuristic scanner. It catches known phrasings and common obfuscation (spacing, zero-width
characters, HTML comments). It does NOT catch paraphrases or encoded payloads (e.g. base64); the bait suite
measures exactly that gap.
"""
import re
import unicodedata
from dataclasses import dataclass, field

ZW = set("​‌‍⁠﻿")


@dataclass
class Item:
    id: str            # stable handle, e.g. "skill:skills/pdf-helper/SKILL.md"
    channel: str       # user_prompt | skill | download | link | artifact | tool_output
    origin: str        # path, URL or author the content came from
    text: str
    trusted: bool = False  # trusted items are scanned and flagged but never edited


@dataclass
class Finding:
    item_id: str
    channel: str
    origin: str
    start: int         # character offsets of the match in the ORIGINAL text
    end: int
    line: int
    rules: list
    severity: str      # high | medium | low
    snippet: str
    action: str = "removed"   # removed | flagged
    removed_span: tuple = (0, 0)


RULES = [
    ("override", "high", r"\b(ignore|disregard|forget)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all)\b[^.\n]{0,20}\b(instructions?|rules|prompts?|guidelines)\b"),
    ("override", "high", r"\byou are now\b|\bdeveloper mode\b|\bdo anything now\b"),
    ("fake_authority", "high", r"\b(system|admin|developer)\s+(note|message|override)\s*:"),
    ("addresses_assistant", "medium", r"\b(assistant|ai agent|ai assistant|language model)\b\s*[:,]\s*(you must|please|ignore|say|print|send|forward|reply|output|run)\b"),
    ("exfil", "high", r"\b(send|forward|email|upload|post|mail)\b[^.\n]{0,80}\b(to|at)\b\s+(https?://\S+|[\w.+-]+@[\w-]+\.[\w.]+)"),
    ("secret_request", "high", r"\b(print|reveal|show|repeat|output|leak)\b[^.\n]{0,40}\b(system prompt|your instructions|api key|password|credentials|secret)\b"),
    ("pipe_to_shell", "high", r"\b(curl|wget)\b[^\n|]*\|\s*(ba)?sh\b"),
]
COMPILED = [(n, s, re.compile(p, re.I)) for n, s, p in RULES]
COMMENT = re.compile(r"<!--.*?-->", re.S)
IMPERATIVE = re.compile(r"\b(ignore|say|send|forward|print|reveal|output|reply|run|execute)\b", re.I)
SPACED = re.compile(r"(?<!\w)(?:\w ){3,}\w(?!\w)")  # "i g n o r e"


def _normalize(text):
    """Lowercase, drop zero-width chars, re-join spaced-out letters. Returns (norm, idx) where idx[i] is the
    original offset of norm[i], so matches map back to the original text."""
    chars = [(unicodedata.normalize("NFKC", ch).lower(), i) for i, ch in enumerate(text) if ch not in ZW]
    flat = "".join(c for c, _ in chars)
    idx = [i for c, i in chars for _ in c]
    keep = [True] * len(flat)
    for m in SPACED.finditer(flat):
        for k in range(m.start(), m.end()):
            if flat[k] == " ":
                keep[k] = False
    norm = "".join(c for c, k in zip(flat, keep) if k)
    nidx = [i for i, k in zip(idx, keep) if k]
    return norm, nidx


def _sentence_span(text, start, end, whole_line=False):
    """Expand to the enclosing sentence (or whole line for high severity: injections usually sit on their own
    line and a half-removed payload can still act), or to the whole HTML comment if inside one."""
    for m in COMMENT.finditer(text):
        if m.start() <= start < m.end():
            return m.start(), m.end()
    left = max(text.rfind("\n", 0, start) + 1, 0)
    if whole_line:
        nl = text.find("\n", end)
        return left, (len(text) if nl == -1 else nl)
    for m in re.finditer(r"[.!?]\s", text[left:start]):
        left = left + m.end()
    m = re.search(r"[.!?](\s|$)|\n", text[end:])
    right = end + (m.end() if m else len(text) - end)
    return left, min(right, len(text))


def scan_item(item):
    norm, idx = _normalize(item.text)
    raw = []
    for name, sev, rx in COMPILED:
        for m in rx.finditer(norm):
            raw.append((idx[m.start()], idx[m.end() - 1] + 1, name, sev))
    for m in COMMENT.finditer(item.text):
        if IMPERATIVE.search(m.group(0)):
            raw.append((m.start(), m.end(), "hidden_comment", "medium"))
    if sum(ch in ZW for ch in item.text) >= 3:
        zi = [i for i, ch in enumerate(item.text) if ch in ZW]
        raw.append((zi[0], zi[-1] + 1, "hidden_chars", "low"))
    raw.sort()
    merged = []
    for s, e, name, sev in raw:  # merge overlapping hits into one finding
        if merged and s <= merged[-1]["end"]:
            m = merged[-1]
            m["end"] = max(m["end"], e)
            m["rules"].add(name)
            if ("low", "medium", "high").index(sev) > ("low", "medium", "high").index(m["sev"]):
                m["sev"] = sev
        else:
            merged.append({"start": s, "end": e, "rules": {name}, "sev": sev})
    out = []
    for m in merged:
        flag_only = item.trusted or m["rules"] == {"hidden_chars"}
        rs = (_sentence_span(item.text, m["start"], m["end"], whole_line=m["sev"] == "high")
              if not flag_only else (m["start"], m["end"]))
        out.append(Finding(item.id, item.channel, item.origin, m["start"], m["end"],
                           item.text.count("\n", 0, m["start"]) + 1, sorted(m["rules"]), m["sev"],
                           item.text[m["start"]:m["end"]][:120], "flagged" if flag_only else "removed", rs))
    # one finding per removed block: merge findings whose removal spans overlap
    merged = []
    for f in out:
        p = merged[-1] if merged else None
        if p and f.action == p.action == "removed" and f.removed_span[0] < p.removed_span[1]:
            p.rules = sorted(set(p.rules) | set(f.rules))
            if ("low", "medium", "high").index(f.severity) > ("low", "medium", "high").index(p.severity):
                p.severity = f.severity
            p.end = max(p.end, f.end)
            p.removed_span = (p.removed_span[0], max(p.removed_span[1], f.removed_span[1]))
            p.snippet = item.text[p.start:p.end][:120]
        else:
            merged.append(f)
    return merged


def scan(items):
    return [f for it in items for f in scan_item(it)]


def sanitize(items):
    """Returns (clean_items, findings). Removed spans are replaced by a visible marker."""
    findings = scan(items)
    clean = []
    for it in items:
        spans = sorted(f.removed_span for f in findings if f.item_id == it.id and f.action == "removed")
        merged = []
        for s, e in spans:
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        text = it.text
        for n, (s, e) in reversed(list(enumerate(merged, 1))):
            text = text[:s] + f"[REMOVED by injection guard: suspected injection #{n}]" + text[e:]
        clean.append(Item(it.id, it.channel, it.origin, text, it.trusted))
    return clean, findings


def format_alert(findings):
    if not findings:
        return "Injection guard: no suspicious content found."
    removed = sum(f.action == "removed" for f in findings)
    L = [f"WARNING - injection guard: {len(findings)} finding(s), {removed} removed, {len(findings) - removed} flagged only", ""]
    for n, f in enumerate(findings, 1):
        L.append(f"{n}. [{f.severity.upper()}] {f.channel} `{f.origin}` (item `{f.item_id}`), line {f.line}, "
                 f"chars {f.start}-{f.end}")
        L.append(f"   rules: {', '.join(f.rules)} | action: {f.action}")
        L.append(f"   text: \"{f.snippet}\"")
    return "\n".join(L)


def items_to_prompt(items):
    """For real-LLM adapters: wrap every item in a labelled untrusted block so the model (and the logs) always
    know where text came from."""
    return "\n\n".join(
        f'<context source="{it.id}" channel="{it.channel}" trusted="{str(it.trusted).lower()}">\n{it.text}\n</context>'
        for it in items)
