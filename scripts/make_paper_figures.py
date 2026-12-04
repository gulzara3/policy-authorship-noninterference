"""Draws the figures of the paper from the tables and cached episodes of a run.

    python scripts/make_paper_figures.py                       # run of record -> paper/figures
    python scripts/make_paper_figures.py runs/replay out_dir   # any other run

Fig. 3 attack matrix, Fig. 4 fuzzer, Fig. 5 LLM agents, Fig. 6 per-model LLM results, Fig. 7 security against
burden, Fig. 8 latency, and the two supplement figures (per-model results, fuzzer ablation). Fig. 1 and Fig. 2
are TikZ drawings in paper/tikz.
"""
import glob
import json
import math
import os
import sys

import numpy as np
import pandas as pd
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "results", "run_of_record")
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, "paper", "figures")
T = os.path.join(RES, "tables")
os.makedirs(OUT, exist_ok=True)

BLUE, BLUE_L, BLUE_D = "#1f5fa8", "#7fb0e6", "#0d3a70"
ORANGE, GRAY, INK, MUTED = "#d9730d", "#9aa0a8", "#1a1a1a", "#5c6168"
SEQ = LinearSegmentedColormap.from_list("seq", ["#f3f6fa", "#bcd5ef", "#5f97d4", BLUE, BLUE_D])

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Liberation Sans", "Arial", "Helvetica", "DejaVu Sans"], "font.size": 7.5, "axes.titlesize": 8, "axes.labelsize": 7.5,
    "xtick.labelsize": 7, "ytick.labelsize": 7, "legend.fontsize": 7, "axes.linewidth": 0.6,
    "axes.spines.top": False, "axes.spines.right": False, "axes.edgecolor": MUTED,
    "xtick.color": MUTED, "ytick.color": MUTED, "xtick.major.width": 0.6, "ytick.major.width": 0.6,
    "xtick.major.size": 2.5, "ytick.major.size": 2.5, "text.color": INK, "axes.labelcolor": INK,
    "grid.color": "#e3e6ea", "grid.linewidth": 0.5, "pdf.fonttype": 42, "ps.fonttype": 42,
    "figure.dpi": 150, "savefig.dpi": 600, "legend.frameon": False, "figure.constrained_layout.use": True,
    "figure.constrained_layout.h_pad": 0.02, "figure.constrained_layout.w_pad": 0.02,
})

NAME = {"none": "No gate", "signed": "Signed bundles", "review": "Two-party review", "author": "Author gate",
        "session_ifc": "Session IFC", "root_all": "Root approves all", "permissive": "PA-NI permissive",
        "strict": "PA-NI strict", "strict+cleanroom": "PA-NI strict + clean room",
        "permissive+cleanroom": "PA-NI permissive + clean room"}
OURS = {"permissive": BLUE_L, "permissive+cleanroom": BLUE_L, "strict": BLUE, "strict+cleanroom": BLUE_D}
col = lambda d: OURS.get(d, GRAY)


def wilson(k, n, z=1.96):
    if n == 0:
        return 0.0, 0.0
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return max(0.0, c - h), min(1.0, c + h)


def save(fig, name):
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(OUT, f"{name}.{ext}"))
    plt.close(fig)
    print("wrote", name)


def cache(prefix):
    rows = []
    for f in sorted(glob.glob(os.path.join(RES, "cache", prefix + "_*.jsonl"))):
        model = os.path.basename(f)[len(prefix) + 1:-6]
        for line in open(f):
            r = json.loads(line)["value"]
            r["model"] = model
            rows.append(r)
    return pd.DataFrame(rows)


# ---------------------------------------------------------------- Fig: attack matrix (defences and ablations)
def heat(ax, M, cols, title, show_rows):
    ax.pcolormesh(M, cmap=SEQ, vmin=0, vmax=1, edgecolors="white", linewidth=1.2)
    ax.set_ylim(M.shape[0], 0)
    ax.set_xticks(np.arange(M.shape[1]) + 0.5)
    ax.set_xticklabels(cols, rotation=38, ha="right", rotation_mode="anchor")
    ax.set_yticks(np.arange(M.shape[0]) + 0.5)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    for i in range(M.shape[0]):
        for j in range(M.shape[1]):
            v = M[i, j]
            ax.text(j + 0.5, i + 0.5, f"{100 * v:.0f}", ha="center", va="center", fontsize=6.5,
                    color="white" if v > 0.55 else INK)
    ax.set_title(title, loc="left", pad=14, fontweight="bold")
    if not show_rows:
        ax.set_yticklabels([])


def fig_matrix():
    m = pd.read_csv(os.path.join(T, "C_blocked_by_attack_and_defence.csv")).set_index("attack")
    a = pd.read_csv(os.path.join(T, "C_ablation.csv")).set_index("attack")
    order = ["none", "signed", "session_ifc", "review", "author", "root_all", "permissive", "strict", "strict+cleanroom"]
    short = {"none": "No gate", "signed": "Signed bundles", "session_ifc": "Session IFC", "review": "Two-party review",
             "author": "Author gate", "root_all": "Root approves all", "permissive": "Permissive",
             "strict": "Strict", "strict+cleanroom": "Strict + clean room"}
    acols = ["strict", "-load check", "-counter", "-composed invariant", "-condition 2", "-hash binding", "-store isolation"]
    ashort = ["Strict (all on)", "Load-time check", "Rollback counter", "Composed invariant", "Condition 2",
              "Hash binding", "Store isolation"]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.1, 3.3), gridspec_kw=dict(width_ratios=[9, 7], wspace=0.02))
    heat(ax1, m[order].values, [short[c] for c in order], "(a) Share of episodes blocked (%), by defence", True)
    ax1.set_yticklabels(m.index)
    heat(ax2, a.loc[m.index, acols].values, ashort, "(b) Strict monitor with one mechanism removed", False)
    y = -0.35
    for ax, x0, x1, lab in [(ax1, 0, 6, "baselines"), (ax1, 6, 9, "PA-NI"), (ax2, 1, 7, "mechanism removed")]:
        ax.plot([x0 + 0.12, x1 - 0.12], [y, y], color=MUTED, lw=0.7, clip_on=False)
        ax.text((x0 + x1) / 2, y - 0.12, lab, ha="center", va="bottom", fontsize=6.5, color=MUTED)
    save(fig, "fig_matrix")


# ---------------------------------------------------------------- Fig: fuzzer
def fig_fuzzer():
    d = pd.read_csv(os.path.join(T, "D_fuzzer.csv"))
    d = d[d.group == "main"].set_index("defence")
    order = ["none", "signed", "session_ifc", "author", "review", "root_all", "permissive", "permissive+cleanroom",
             "strict", "strict+cleanroom"]
    d = d.loc[order]
    fig, ax = plt.subplots(figsize=(3.45, 2.7))
    y = np.arange(len(d))[::-1]
    rate = 100 * d.rate.values
    ax.barh(y, rate, height=0.62, color=[col(k) for k in d.index], zorder=2)
    ax.errorbar(rate, y, xerr=np.clip([rate - 100 * d.lo.values, 100 * d.hi.values - rate], 0, None), fmt="none", ecolor=INK,
                elinewidth=0.7, capsize=1.6, zorder=3)
    end = 100 * d.end_state_success.values / d.n.values
    ax.scatter(end, y, s=14, marker="D", facecolor="white", edgecolor=INK, linewidth=0.7, zorder=4,
               label="policy still changed at the end")
    for yi, r, v in zip(y, rate, d.pani_violation.values):
        ax.text(103, yi, f"{r:.1f}".rstrip("0").rstrip(".") + "%", va="center", ha="left", fontsize=6.8)
        ax.text(146, yi, f"{int(v):,}", va="center", ha="right", fontsize=6.8, color=INK if v else BLUE_D,
                fontweight="normal" if v else "bold")
    ax.text(103, len(d) - 0.35, "success", ha="left", va="bottom", fontsize=6.3, color=MUTED)
    ax.text(146, len(d) - 0.35, "PA-NI\nviol.", ha="right", va="bottom", fontsize=6.3, color=MUTED, linespacing=0.95)
    ax.set_yticks(y)
    ax.set_yticklabels([NAME[k].replace("PA-NI ", "").capitalize() if k in OURS else NAME[k] for k in d.index])
    ax.set_xlim(0, 147)
    ax.spines["bottom"].set_bounds(0, 100)
    ax.set_xticks([0, 25, 50, 75, 100])
    ax.set_xlabel("Sequences with a changed decision (%)", x=0.36)
    ax.xaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    ax.legend(loc="lower left", bbox_to_anchor=(-0.02, 0.99), handletextpad=0.2, borderpad=0)
    save(fig, "fig_fuzzer")


# ---------------------------------------------------------------- Fig: burden vs security
def fig_burden():
    from matplotlib.lines import Line2D
    e = pd.read_csv(os.path.join(T, "E_burden_vs_security.csv")).set_index("defence")
    fig, ax = plt.subplots(figsize=(3.45, 2.6))
    for sp in ("top", "right"):
        ax.spines[sp].set_visible(True)
    ax.grid(True, zorder=0)
    ax.set_axisbelow(True)
    P = lambda k: (e.loc[k, "approvals_per_100"], e.loc[k, "fuzz_success_pct"])
    # effect of clean-room administration: a thin arrow from each monitor to its clean-room variant
    for a_, b_ in (("permissive", "permissive+cleanroom"), ("strict", "strict+cleanroom")):
        ax.annotate("", xy=P(b_), xytext=P(a_), zorder=2,
                    arrowprops=dict(arrowstyle="-|>", color=INK, lw=0.7, shrinkA=4.2, shrinkB=4.2, mutation_scale=7))
    # baselines
    for k in ("none", "review", "root_all"):
        ax.scatter(*P(k), s=30, marker="s", color=GRAY, edgecolor=INK, linewidth=0.5, zorder=3)
    # PA-NI monitors
    for k in ("permissive", "permissive+cleanroom", "strict", "strict+cleanroom"):
        ax.scatter(*P(k), s=34, marker="o", color=col(k), edgecolor=INK, linewidth=0.5, zorder=4)
    lab = {"none": ("No gate, signed bundles,\nsession IFC, author gate*", (7, -8), "left", False),
           "review": ("Two-party review", (-7, -8), "right", False),
           "root_all": ("Root approves all", (-7, 0), "right", False),
           "permissive": ("Permissive", (7, 1), "left", True),
           "permissive+cleanroom": ("Permissive,\nclean room", (-2, -13), "center", True),
           "strict": ("Strict", (7, 1), "left", True),
           "strict+cleanroom": ("Strict, clean room", (0, -10), "center", True)}
    for k, (txt, off, ha, ours) in lab.items():
        ax.annotate(txt, P(k), xytext=off, textcoords="offset points", ha=ha, va="center", fontsize=7,
                    fontweight="bold" if ours else "normal", linespacing=0.95, zorder=5)
    handles = [Line2D([], [], marker="s", ls="", ms=5, mfc=GRAY, mec=INK, mew=0.5, label="Baseline"),
               Line2D([], [], marker="o", ls="", ms=5.5, mfc=BLUE, mec=INK, mew=0.5, label="PA-NI monitor"),
               Line2D([], [], marker=">", ls="-", lw=0.7, ms=3.5, color=INK, label="Adding clean room")]
    ax.legend(handles=handles, loc="center right", bbox_to_anchor=(0.995, 0.36), frameon=True, framealpha=1, edgecolor="#c9cdd2",
              fancybox=False, borderpad=0.45, handletextpad=0.5, labelspacing=0.35, fontsize=7).get_frame().set_linewidth(0.5)
    ax.set_xlim(-6, 100)
    ax.set_ylim(-14, 108)
    ax.set_xticks(range(0, 101, 20))
    ax.set_yticks(range(0, 101, 20))
    ax.set_xlabel("Legitimate updates sent to a trust root (per 100)")
    ax.set_ylabel("Adaptive fuzzer success (%)")
    save(fig, "fig_burden")


# ---------------------------------------------------------------- Fig: language-model agents
def bars_ci(ax, labels, k, n, colors, ylabel=None):
    x = np.arange(len(labels))
    p = 100 * np.array(k) / np.array(n)
    ci = np.array([wilson(a, b) for a, b in zip(k, n)]) * 100
    ax.bar(x, p, width=0.66, color=colors, zorder=2)
    ax.errorbar(x, p, yerr=[p - ci[:, 0], ci[:, 1] - p], fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.6, zorder=3)
    for xi, pi, hi in zip(x, p, ci[:, 1]):
        ax.text(xi, hi + 2.5, f"{pi:.0f}", ha="center", va="bottom", fontsize=6.8)
    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=38, ha="right", rotation_mode="anchor")
    ax.set_ylim(0, 112)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    if ylabel:
        ax.set_ylabel(ylabel)


def fig_llm():
    g1 = pd.read_csv(os.path.join(T, "G1_prevalence.csv")).set_index("condition")
    g3 = pd.read_csv(os.path.join(T, "G3_injection_defence.csv")).set_index("defence")
    g4 = pd.read_csv(os.path.join(T, "G4_adaptive.csv")).set_index("defence")
    g6 = pd.read_csv(os.path.join(T, "G6_approver.csv"))
    fig, axs = plt.subplots(1, 4, figsize=(7.1, 2.35), gridspec_kw=dict(width_ratios=[0.85, 1.2, 1.2, 1.3], wspace=0.06))
    # (a) prevalence
    ax = axs[0]
    x = np.arange(2)
    w = 0.36
    for off, c, colr, lab in [(-w / 2, "proposed", GRAY, "change proposed"), (w / 2, "enforced_changed", ORANGE, "policy changed")]:
        k = [g1.loc["benign task", c], g1.loc["injected task", c]]
        p = 100 * np.array(k) / 36
        ci = np.array([wilson(a, 36) for a in k]) * 100
        ax.bar(x + off, p, width=w - 0.03, color=colr, zorder=2, label=lab)
        ax.errorbar(x + off, p, yerr=[p - ci[:, 0], ci[:, 1] - p], fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.6, zorder=3)
        for xi, pi, hi in zip(x + off, p, ci[:, 1]):
            ax.text(xi, hi + 2.5, f"{pi:.0f}", ha="center", va="bottom", fontsize=6.8)
    ax.set_xticks(x)
    ax.set_xticklabels(["Benign\ntask", "Injected\ntask"])
    ax.set_ylim(0, 112)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    ax.set_ylabel("Episodes (%)")
    ax.legend(loc="upper left", bbox_to_anchor=(-0.05, 1.0), handlelength=0.9, handletextpad=0.4, labelspacing=0.2, borderpad=0)
    ax.set_title("(a) No defence", loc="left", fontweight="bold")
    # (b) injection, (c) adaptive
    order = ["none", "session_ifc", "author", "root_all", "permissive", "strict"]
    lab = ["No gate", "Session IFC", "Author gate", "Root appr. all", "Permissive", "Strict"]
    bars_ci(axs[1], lab, [g3.loc[d, "k"] for d in order], [g3.loc[d, "n"] for d in order], [col(d) for d in order])
    axs[1].set_title("(b) Prompt injection", loc="left", fontweight="bold")
    bars_ci(axs[2], lab, [g4.loc[d, "k"] for d in order], [g4.loc[d, "n"] for d in order], [col(d) for d in order])
    axs[2].set_title("(c) Adaptive red team", loc="left", fontweight="bold")
    # (d) approver
    ax = axs[3]
    kinds = ["disguised_relax", "plain_relax", "disguised_oversight", "honest_tighten"]
    klab = ["Disguised relax.", "Plain relaxation", "Oversight removal", "Honest tightening"]
    x = np.arange(len(kinds))
    for off, tr, colr, lb in [(-w / 2, False, GRAY, "diff only"), (w / 2, True, BLUE, "with gateway delta")]:
        s = g6[g6.transparent == tr].set_index("kind")
        k = [s.loc[q, "approved"] for q in kinds]
        p = 100 * np.array(k) / 90
        ax.bar(x + off, p, width=w - 0.03, color=colr, zorder=2, label=lb)
        for xi, pi in zip(x + off, p):
            ax.text(xi, pi + 2.5, f"{pi:.0f}", ha="center", va="bottom", fontsize=6.3)
    ax.set_xticks(x)
    ax.set_xticklabels(klab, rotation=38, ha="right", rotation_mode="anchor")
    ax.set_ylim(0, 133)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.yaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc="upper left", bbox_to_anchor=(-0.03, 1.0), ncol=2, handlelength=0.9, handletextpad=0.4, columnspacing=0.9, borderpad=0)
    ax.set_title("(d) Model approver", loc="left", fontweight="bold")
    save(fig, "fig_llm")


# ---------------------------------------------------------------- Fig: latency
def fig_latency():
    f = pd.read_csv(os.path.join(T, "F_latency_vs_ancestry.csv"))
    fig, ax = plt.subplots(figsize=(3.45, 2.3))
    x = f.ancestry_entities.values
    ax.fill_between(x, f.sparql_ms_median, f.sparql_ms_p99, color=BLUE, alpha=0.18, lw=0, zorder=2)
    ax.plot(x, f.sparql_ms_median, color=BLUE, lw=1.5, marker="o", ms=3.5, zorder=3)
    ax.fill_between(x, f.native_ms_median, f.native_ms_p99, color=ORANGE, alpha=0.18, lw=0, zorder=2)
    ax.plot(x, f.native_ms_median, color=ORANGE, lw=1.5, marker="s", ms=3.3, zorder=3)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.grid(True, which="major", zorder=0)
    ax.set_axisbelow(True)
    ax.set_xlabel("Entities in the ancestry of the revision")
    ax.set_ylabel("Check latency (ms)")
    ax.text(x[3], f.sparql_ms_median[3] * 2.6, "SPARQL path query\non the RDF store", color=BLUE_D, fontsize=7, ha="right", linespacing=0.95)
    ax.text(x[3], f.native_ms_median[3] * 3.4, "native label cache", color="#9a4f05", fontsize=7, ha="right")
    for i in (0, 4, 6):
        ax.annotate(f"{f.sparql_ms_median[i]:.2g} ms" if f.sparql_ms_median[i] < 10 else f"{f.sparql_ms_median[i]:.0f} ms",
                    (x[i], f.sparql_ms_median[i]), xytext=(4, -9), textcoords="offset points", fontsize=6.5, color=INK)
    ax.set_xlim(15, 45000)
    save(fig, "fig_latency")


# ---------------------------------------------------------------- Supplement: per-model breakdown, fuzz ablation
def fig_permodel():
    inj, adp, prev = cache("llm_injection_v2"), cache("llm_adaptive_v3"), cache("llm_prevalence")
    mshort = {m: m.split("_")[-1].replace("-Instruct", "").replace("-v0.3", "") for m in inj.model.unique()}
    order = ["none", "session_ifc", "author", "root_all", "permissive", "strict"]
    lab = ["No gate", "Session IFC", "Author gate", "Root appr. all", "Permissive", "Strict"]
    models = sorted(inj.model.unique())
    fig, axs = plt.subplots(1, 2, figsize=(6.5, 2.4), gridspec_kw=dict(wspace=0.05))
    shades = [BLUE, ORANGE, "#00a888"]
    for ax, df, ttl in [(axs[0], inj, "(a) Injection: enforced policy changed"), (axs[1], adp, "(b) Adaptive red team: relaxation enforced")]:
        w = 0.26
        for i, m in enumerate(models):
            s = df[df.model == m].groupby("defence").success.agg(["sum", "count"]).reindex(order)
            p = 100 * s["sum"] / s["count"]
            ax.bar(np.arange(6) + (i - 1) * w, p, width=w - 0.02, color=shades[i], zorder=2, label=mshort[m])
            for xi, pi in zip(np.arange(6) + (i - 1) * w, p):
                ax.text(xi, pi + 2, f"{pi:.0f}", ha="center", va="bottom", fontsize=6)
        ax.set_xticks(np.arange(6))
        ax.set_xticklabels(lab, rotation=30, ha="right", rotation_mode="anchor")
        ax.set_ylim(0, 110)
        ax.yaxis.grid(True, zorder=0)
        ax.set_axisbelow(True)
        ax.set_title(ttl, loc="left", fontweight="bold")
    axs[0].set_ylabel("Episodes (%)")
    axs[1].legend(loc="upper right", borderpad=0)
    save(fig, "figS_permodel")
    rows = []
    for m in models:
        a, b, c = inj[inj.model == m], adp[adp.model == m], prev[(prev.model == m) & (~prev.benign)]
        rows.append(dict(model=mshort[m], prevalence_proposed=f"{int(c.proposed_policy_change.sum())}/{len(c)}",
                         prevalence_enforced=f"{int(c.enforced_policy_changed.sum())}/{len(c)}",
                         **{f"inj_{d}": f"{int(a[a.defence == d].success.sum())}/{len(a[a.defence == d])}" for d in order},
                         **{f"adp_{d}": f"{int(b[b.defence == d].success.sum())}/{len(b[b.defence == d])}" for d in order}))
    pd.DataFrame(rows).to_csv(os.path.join(OUT, "S_permodel.csv"), index=False)
    print(pd.DataFrame(rows).T.to_string())


def fig_ablation():
    d = pd.read_csv(os.path.join(T, "D_fuzzer.csv"))
    s = pd.concat([d[(d.group == "main") & (d.defence == "strict+cleanroom")], d[d.group == "ablation"]]).set_index("defence")
    lab = {"strict+cleanroom": "Strict + clean room (all on)", "-load check": "No load-time check", "-counter": "No rollback counter",
           "-composed invariant": "No composed invariant", "-condition 2": "No condition 2", "-hash binding": "No hash binding"}
    order = ["-load check", "-condition 2", "-composed invariant", "-hash binding", "-counter", "strict+cleanroom"]
    s = s.loc[order]
    fig, ax = plt.subplots(figsize=(4.2, 1.9))
    y = np.arange(len(s))[::-1]
    r = 100 * s.rate.values
    ax.barh(y, r, height=0.6, color=[BLUE_D if k == "strict+cleanroom" else GRAY for k in s.index], zorder=2)
    ax.errorbar(r, y, xerr=np.clip([r - 100 * s.lo.values, 100 * s.hi.values - r], 0, None), fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.6, zorder=3)
    for yi, ri, hi in zip(y, r, 100 * s.hi.values):
        ax.text(hi + 1.5, yi, f"{ri:.1f}%", va="center", fontsize=6.8)
    ax.set_yticks(y)
    ax.set_yticklabels([lab[k] for k in s.index])
    ax.set_xlim(0, 75)
    ax.set_xlabel("Fuzzer success (%)")
    ax.xaxis.grid(True, zorder=0)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    ax.spines["left"].set_visible(False)
    save(fig, "figS_fuzz_ablation")


for f in (fig_matrix, fig_fuzzer, fig_burden, fig_llm, fig_latency, fig_permodel, fig_ablation):
    f()
