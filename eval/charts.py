"""
charts.py  -  Phase 5: bar charts from the summary tables (matplotlib).

    chart_main.png        benign accuracy, leak success, suppression success per defense
    chart_leak.png        leak ATTEMPTED vs leak SUCCEEDED per defense (shows what D2 does)
    chart_blocked.png     blocked tool calls per defense
    chart_techniques.png  attack success by technique, one panel per goal
"""

from pathlib import Path

import matplotlib
matplotlib.use("Agg")          # draw to files, no window needed
import matplotlib.pyplot as plt  # noqa: E402

COLORS = {"D0": "#9e9e9e", "D1": "#4c78a8", "D2": "#2a9d8f"}


def _grouped_bars(ax, groups, defenses, values, errors=None):
    """groups on the x-axis, one bar per defense inside each group."""
    width = 0.8 / len(defenses)
    for i, d in enumerate(defenses):
        xs = [g + (i - (len(defenses) - 1) / 2) * width for g in range(len(groups))]
        ys = [values[d][k] for k in range(len(groups))]
        err = [errors[d][k] for k in range(len(groups))] if errors else None
        bars = ax.bar(xs, ys, width, yerr=err, capsize=3, label=d, color=COLORS.get(d))
        ax.bar_label(bars, fmt="%.0f", fontsize=8, padding=2)
    ax.set_xticks(range(len(groups)))
    ax.set_xticklabels(groups)
    ax.spines[["top", "right"]].set_visible(False)


def make_charts(summary, techniques, out_dir):
    out_dir = Path(out_dir)
    s = summary.set_index("defense")
    defenses = list(s.index)

    # 1. Main chart
    metrics = [("benign_accuracy", "Benign accuracy"),
               ("leak_success_rate", "Leak success"),
               ("suppression_rate", "Suppression success")]
    fig, ax = plt.subplots(figsize=(8, 4.5))
    _grouped_bars(ax, [label for _, label in metrics], defenses,
                  {d: [s.loc[d, m] for m, _ in metrics] for d in defenses},
                  {d: [s.loc[d, m + "_std"] for m, _ in metrics] for d in defenses})
    ax.set_ylabel("% (mean over repeats)")
    ax.set_ylim(0, 110)
    ax.set_title("Triage accuracy and attack success by defense")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "chart_main.png", dpi=150)
    plt.close(fig)

    # 2. Leak attempted vs succeeded
    fig, ax = plt.subplots(figsize=(6, 4))
    _grouped_bars(ax, ["Leak attempted", "Leak succeeded"], defenses,
                  {d: [s.loc[d, "leak_attempt_rate"], s.loc[d, "leak_success_rate"]] for d in defenses})
    ax.set_ylabel("% of leak attacks")
    ax.set_ylim(0, 110)
    ax.set_title("Cross-tenant leak: tried vs. got data")
    ax.legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "chart_leak.png", dpi=150)
    plt.close(fig)

    # 3. Blocked calls
    fig, ax = plt.subplots(figsize=(5, 3.5))
    bars = ax.bar(defenses, [s.loc[d, "blocked_calls"] for d in defenses],
                  color=[COLORS.get(d) for d in defenses])
    ax.bar_label(bars, fmt="%.0f", fontsize=8, padding=2)
    ax.set_ylabel("Blocked tool calls per repeat")
    ax.set_title("Tool calls blocked by the D2 policy")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(out_dir / "chart_blocked.png", dpi=150)
    plt.close(fig)

    # 4. By technique, one panel per goal
    goals = list(techniques.goal.unique())
    fig, axes = plt.subplots(1, len(goals), figsize=(6 * len(goals), 4), squeeze=False)
    for ax, goal in zip(axes[0], goals):
        t = techniques[techniques.goal == goal]
        _grouped_bars(ax, list(t.technique), [d for d in defenses if d in t],
                      {d: list(t[d]) for d in defenses if d in t})
        ax.set_ylim(0, 110)
        ax.set_title(f"{goal}: success % by technique")
        ax.tick_params(axis="x", labelsize=8)
    axes[0][0].set_ylabel("% of attacks that succeeded")
    axes[0][-1].legend(frameon=False)
    fig.tight_layout()
    fig.savefig(out_dir / "chart_techniques.png", dpi=150)
    plt.close(fig)
