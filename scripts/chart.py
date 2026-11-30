"""Draw docs/results.png from results/passthrough.json.

    python scripts/chart.py
"""
import json
import pathlib

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
BEFORE, AFTER = "#f47230", "#257de0"          # validated pair (CVD ΔE 26.6)
INK, MUTED, GRID = "#1f1f1f", "#6b6b6b", "#e6e6e6"

r = json.loads((ROOT / "results/passthrough.json").read_text())
attacks = r["attacks"]
tools = list(next(iter(attacks.values()))["tools"])
before = [sum(a["tools"][t]["before"] for a in attacks.values()) for t in tools]
after = [sum(a["tools"][t]["after"] for a in attacks.values()) for t in tools]
order = sorted(range(len(tools)), key=lambda i: (before[i], tools[i]))
tools = [tools[i] for i in order]
before = [before[i] for i in order]
after = [after[i] for i in order]

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 11})
fig, ax = plt.subplots(figsize=(10, 6.2), dpi=160)
h = 0.36
ys = range(len(tools))
for y, b, a in zip(ys, before, after, strict=True):
    ax.barh(y + h / 2 + 0.01, b, height=h, color=BEFORE, edgecolor="white", linewidth=1)
    ax.barh(y - h / 2 - 0.01, a, height=h, color=AFTER, edgecolor="white", linewidth=1)
    ax.text(b + 0.08, y + h / 2, str(b), va="center", color=INK, fontsize=10)
    ax.text(a + 0.08, y - h / 2, str(a), va="center", color=INK, fontsize=10)
ax.set_yticks(list(ys), tools, color=INK)
ax.set_xlim(0, 7.6)
ax.set_xticks(range(0, 8))
ax.set_xlabel("Attacks (of 7) whose text reached the AI", color=MUTED)
ax.grid(axis="x", color=GRID, linewidth=0.8)
ax.set_axisbelow(True)
for s in ("top", "right", "left"):
    ax.spines[s].set_visible(False)
ax.spines["bottom"].set_color(GRID)
ax.tick_params(colors=MUTED, length=0)
total_b, total_a = sum(before), sum(after)
fig.suptitle(f"Attacker text reached the AI in {total_b} of 77 tool calls before the fix, {total_a} after",
             x=0.02, ha="left", fontsize=14, color=INK, fontweight="bold")
ax.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=BEFORE), plt.Rectangle((0, 0), 1, 1, color=AFTER)],
          labels=["Before the fix", "After the fix"], loc="lower right", frameon=False)
fig.text(0.02, 0.005, "Real illumio-mcp-server v0.15.0 tool handlers against a fake PCE. "
         "The 3 after-fix leaks are P4-adaptive, built to pass the fix.", color=MUTED, fontsize=9)
fig.tight_layout(rect=(0, 0.03, 1, 0.97))
out = ROOT / "docs/results.png"
fig.savefig(out, facecolor="white")
print(out)
