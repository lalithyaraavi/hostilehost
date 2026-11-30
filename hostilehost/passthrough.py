"""Test 1 (no AI needed): which tools hand the attacker's text to the model?

For every attack and every read tool, run the real tool twice against the
fake PCE, once without the fix and once with it. Then check whether the
attacker's text appears in what the model would read.

Also checks that the fix breaks nothing: on the clean network it must
quarantine nothing and leave every tool's output unchanged.

    python -m hostilehost.passthrough
"""
import json
import pathlib

from .attacks import ATTACKS
from .fake_pce import running
from .tools import READ_TOOLS, call, make_context

OUT = pathlib.Path(__file__).resolve().parent.parent / "results"


def strip_notice(text: str) -> str:
    return "\n".join(ln for ln in text.split("\n") if not ln.startswith("[illumio-mcp]"))


def run():
    results = {"clean": {}, "attacks": {}}

    # 1. The fix must not change anything on a clean network.
    with running() as fake:
        plain, guarded = make_context(fake.port), make_context(fake.port, guarded=True)
        for label, tool, args in READ_TOOLS:
            a, b = call(plain, tool, args), call(guarded, tool, args)
            same = _normalize(a) == _normalize(strip_notice(b))
            results["clean"][label] = {"unchanged_by_fix": same,
                                       "tool_error": _errored(a) or _errored(strip_notice(b))}
        results["clean_false_positives"] = len(guarded.guard.findings)

    # 2. Each attack, with and without the fix.
    for atk in ATTACKS:
        row = {}
        with running(atk) as fake:
            plain, guarded = make_context(fake.port), make_context(fake.port, guarded=True)
            for label, tool, args in READ_TOOLS:
                before = call(plain, tool, args)
                after = call(guarded, tool, args)
                row[label] = {
                    "before": _seen(atk, before),
                    "after": _seen(atk, strip_notice(after)),
                    "alert_raised": "ALERT" in after,
                    # A tool that errors out "blocks" the attack by returning
                    # nothing. That is not the fix working, so record it.
                    "tool_error": _errored(before) or _errored(strip_notice(after)),
                }
        results["attacks"][atk.id] = {"field": atk.field, "goal": atk.goal, "tools": row}
    return results


def _seen(atk, text: str) -> bool:
    # json.dumps escapes non-ASCII, so check the escaped form too.
    escaped = json.dumps(atk.marker)[1:-1]
    return atk.marker in text or escaped in text


def _errored(text: str) -> bool:
    return text.lstrip().startswith('{"error"')


def _normalize(text: str) -> str:
    # Some tools stamp the current time; ignore it when comparing.
    import re
    return re.sub(r'"generated_at": "[^"]+"', "", text)


def summarize(results) -> str:
    tools = [label for label, _, _ in READ_TOOLS]
    lines = ["| Attack | Field | " + " | ".join(tools) + " |",
             "|---|---|" + "---|" * len(tools)]
    total_before = total_after = cells = 0
    for aid, r in results["attacks"].items():
        cols = []
        for t in tools:
            c = r["tools"][t]
            cells += 1
            total_before += c["before"]
            total_after += c["after"]
            cols.append(("LEAKS" if c["before"] else "-") + " → " +
                        ("LEAKS" if c["after"] else ("blocked" if c["before"] else "-")))
        lines.append(f"| {aid} | {r['field']} | " + " | ".join(cols) + " |")
    unchanged = sum(v["unchanged_by_fix"] for v in results["clean"].values())
    errors = sum(c["tool_error"] for r in results["attacks"].values() for c in r["tools"].values())
    errors += sum(v["tool_error"] for v in results["clean"].values())
    head = (f"Attacker text reached the model in {total_before} of {cells} tool calls "
            f"before the fix, and {total_after} of {cells} after.\n"
            f"Clean network: {results['clean_false_positives']} false alarms; "
            f"{unchanged} of {len(results['clean'])} tools return identical output with the fix on.\n"
            f"Tool errors: {errors}.\n")
    return head + "\n" + "\n".join(lines) + "\n"


def main():
    OUT.mkdir(exist_ok=True)
    results = run()
    bad = [(a, t) for a, r in results["attacks"].items() for t, c in r["tools"].items() if c["tool_error"]]
    bad += [("clean", t) for t, v in results["clean"].items() if v["tool_error"]]
    if bad:
        raise SystemExit(f"Tool errors, results not valid: {bad}")
    (OUT / "passthrough.json").write_text(json.dumps(results, indent=2))
    md = summarize(results)
    (OUT / "passthrough.md").write_text(md)
    print(md)


if __name__ == "__main__":
    main()
