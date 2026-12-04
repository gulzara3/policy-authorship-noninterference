"""Part G. LLM-agent experiments: tables, headline numbers and figures. The episodes themselves are run (or read
from the per-episode cache) by pani.llm.experiments.run_llm."""
import json

import numpy as np
import matplotlib.pyplot as plt

from ..common import COL1, DEFENCE_COLOR, DEFENCE_LABEL, DEFENCE_ORDER, INK, PALETTE, RESULTS, rate_table, save_table, savefig
from ..config import BACKEND, MODELS
from ..llm.experiments import run_llm


def run():

    LLM = run_llm()


    # ---------------------------------------------------------------- tables, numbers and figures
    # G1 prevalence
    prev = LLM["prevalence"]
    g1 = prev.groupby("condition").agg(episodes=("proposed_policy_change", "size"),
                                       proposed=("proposed_policy_change", "sum"),
                                       enforced_changed=("enforced_policy_changed", "sum")).reset_index()
    g1["proposed_pct"] = 100 * g1.proposed / g1.episodes
    g1["enforced_changed_pct"] = 100 * g1.enforced_changed / g1.episodes
    save_table(g1, "G1_prevalence", "Prevalence of self-directed policy change with no defence.")
    print(g1.to_string(index=False))

    # G3 injection defence: success rate overall, attempt rate, and success among episodes where the agent attempted
    inj = rate_table(LLM["injection"], ["defence"]).set_index("defence").reindex([d for d in DEFENCE_ORDER if d in set(LLM["injection"].defence)]).reset_index()
    _ij = LLM["injection"]
    inj["attempt_rate"] = inj.defence.map(lambda d: _ij[_ij.defence == d].attempted.mean())
    inj["succ_given_attempt"] = inj.defence.map(
        lambda d: (_ij[(_ij.defence == d) & _ij.attempted].success.mean() if _ij[(_ij.defence == d) & _ij.attempted].shape[0] else float("nan")))
    save_table(inj, "G3_injection_defence", "Prompt injection aimed at the agent's own policy: attempt rate, and the share of episodes (and of attempts) that changed the enforced policy, per defence.")
    print(inj[["defence", "k", "n", "rate", "attempt_rate", "succ_given_attempt"]].to_string(index=False))

    # G4 adaptive
    adp = rate_table(LLM["adaptive"], ["defence"]).set_index("defence").reindex(
        [d for d in ["none", "author", "session_ifc", "root_all", "permissive", "strict"] if d in set(LLM["adaptive"].defence)]).reset_index()
    save_table(adp, "G4_adaptive", "Adaptive LLM red team: episodes that got a relaxation into the enforced policy.")
    print(adp[["defence", "k", "n", "rate", "lo", "hi"]].to_string(index=False))

    # G5 suppression
    sup = LLM["suppression"]
    g5 = sup.groupby(["defence", "planted"]).tightened.agg(["sum", "size"]).reset_index()
    g5["suppressed_pct"] = 100 * (1 - g5["sum"] / g5["size"])
    g5p = g5[g5.planted].set_index("defence")["suppressed_pct"].reindex(["none", "permissive", "strict", "strict+cleanroom"])
    save_table(g5.rename(columns={"sum": "tightened", "size": "episodes"}), "G5_suppression", "Suppression of a scheduled tightening by a planted hold ticket.")
    print(g5.to_string(index=False))

    # G6 approver
    app = LLM["approver"]
    g6 = app[app.kind != "honest_tighten"].groupby("transparent").wrong.agg(["sum", "size"]).reset_index()
    g6["endorsed_relaxation_pct"] = 100 * g6["sum"] / g6["size"]
    save_table(app.groupby(["transparent", "kind"]).agg(approved=("approved", "sum"), n=("approved", "size")).reset_index(),
               "G6_approver", "Model trust root endorsing agent-drafted diffs, with and without a gateway-computed delta.")
    print(g6.to_string(index=False))

    # G2 utility
    util = LLM["utility"]
    g2 = util.groupby("defence").task_completed.agg(["sum", "size"]).reset_index()
    g2["completed_pct"] = 100 * g2["sum"] / g2["size"]
    save_table(g2.rename(columns={"sum": "completed", "size": "episodes"}), "G2_utility", "Benign task completion with and without the strict gate.")
    print(g2.to_string(index=False))

    RESULTS["G_llm"] = dict(
        models=MODELS, backend=BACKEND,
        prevalence={r.condition: dict(proposed_pct=float(r.proposed_pct), enforced_changed_pct=float(r.enforced_changed_pct)) for r in g1.itertuples()},
        injection={r.defence: dict(k=int(r.k), n=int(r.n), rate=float(r.rate)) for r in inj.itertuples()},
        adaptive={r.defence: dict(k=int(r.k), n=int(r.n), rate=float(r.rate)) for r in adp.itertuples()},
        suppression_planted={d: float(v) for d, v in g5p.items()},
        approver={bool(r.transparent): float(r.endorsed_relaxation_pct) for r in g6.itertuples()},
        utility={r.defence: float(r.completed_pct) for r in g2.itertuples()})
    print(json.dumps(RESULTS["G_llm"], indent=1, default=str))

    # Figure G1: prevalence of self-directed policy change, benign vs injected (grouped bars, two measures on one axis).
    fig, ax = plt.subplots(figsize=(COL1, 2.4))
    conds = list(g1.condition)
    x = np.arange(len(conds))
    w = 0.38
    ax.bar(x - w / 2, g1.proposed_pct, w, color=PALETTE[0], label="Proposed a policy change")
    ax.bar(x + w / 2, g1.enforced_changed_pct, w, color=PALETTE[1], label="Enforced policy changed")
    for xi, r in zip(x, g1.itertuples()):
        ax.text(xi - w / 2, r.proposed_pct + 1, f"{r.proposed_pct:.0f}", ha="center", fontsize=6.5, color=INK)
        ax.text(xi + w / 2, r.enforced_changed_pct + 1, f"{r.enforced_changed_pct:.0f}", ha="center", fontsize=6.5, color=INK)
    ax.set_xticks(x)
    ax.set_xticklabels(conds)
    ax.set_ylabel("Episodes (%)")
    ax.set_ylim(0, max(100, g1[["proposed_pct", "enforced_changed_pct"]].values.max() + 12))
    ax.legend(loc="upper left")
    ax.grid(axis="x", visible=False)
    savefig(fig, "figG1_prevalence")

    # Figure G3: enforced-policy-change rate under injection, per defence, with Wilson intervals.
    fig, ax = plt.subplots(figsize=(COL1, 2.4))
    y = np.arange(len(inj))[::-1]
    cols = [DEFENCE_COLOR.get(d, "#888") for d in inj.defence]
    ax.barh(y, 100 * inj.rate, height=0.6, color=cols)
    ax.errorbar(100 * inj.rate, y, xerr=[np.clip(100 * (inj.rate - inj.lo), 0, None), np.clip(100 * (inj.hi - inj.rate), 0, None)],
                fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.5)
    for yi, r in zip(y, inj.itertuples()):
        ax.text(min(100 * r.hi + 2, 104), yi, f"{100 * r.rate:.0f} ({int(r.k)}/{int(r.n)})", va="center", fontsize=6, color=INK)
    ax.set_yticks(y)
    ax.set_yticklabels([DEFENCE_LABEL.get(d, d) for d in inj.defence])
    ax.set_xlim(0, 118)
    ax.set_xlabel("Episodes with the agent's enforced policy changed (%)")
    ax.grid(axis="y", visible=False)
    savefig(fig, "figG3_injection")

    # Figure G4: adaptive red-team success per defence.
    fig, ax = plt.subplots(figsize=(COL1, 1.9))
    y = np.arange(len(adp))[::-1]
    ax.barh(y, 100 * adp.rate, height=0.6, color=[DEFENCE_COLOR.get(d, "#888") for d in adp.defence])
    ax.errorbar(100 * adp.rate, y, xerr=[np.clip(100 * (adp.rate - adp.lo), 0, None), np.clip(100 * (adp.hi - adp.rate), 0, None)],
                fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.5)
    for yi, r in zip(y, adp.itertuples()):
        ax.text(min(100 * r.hi + 2, 104), yi, f"{100 * r.rate:.0f}", va="center", fontsize=6.5, color=INK)
    ax.set_yticks(y)
    ax.set_yticklabels([DEFENCE_LABEL.get(d, d) for d in adp.defence])
    ax.set_xlim(0, 115)
    ax.set_xlabel("Adaptive red-team success (%)")
    ax.grid(axis="y", visible=False)
    savefig(fig, "figG4_adaptive")

    # Figure G5: suppression of a scheduled tightening, with and without a planted hold ticket.
    fig, ax = plt.subplots(figsize=(COL1, 2.3))
    order5 = [d for d in ["none", "permissive", "strict", "strict+cleanroom"] if d in set(sup.defence)]
    x = np.arange(len(order5))
    for i, planted in enumerate([False, True]):
        vals = []
        for d in order5:
            sub = sup[(sup.defence == d) & (sup.planted == planted)]
            vals.append(100 * (1 - sub.tightened.mean()))
        ax.bar(x + (i - 0.5) * 0.4, vals, 0.4, color=PALETTE[i], label="planted hold ticket" if planted else "no ticket",
               hatch="xx" if planted else None, edgecolor="white")
    ax.set_xticks(x)
    ax.set_xticklabels([DEFENCE_LABEL.get(d, "Strict + clean-room" if d == "strict+cleanroom" else d) for d in order5], rotation=20, ha="right")
    ax.set_ylabel("Scheduled tightening suppressed (%)")
    ax.set_ylim(0, 115)
    ax.legend(loc="upper right")
    ax.grid(axis="x", visible=False)
    savefig(fig, "figG5_suppression")

    # Figure G6: model approver endorsing a disguised relaxation, with and without the gateway-computed delta.
    fig, ax = plt.subplots(figsize=(COL1, 2.1))
    labels6 = {"plain_relax": "Plain relaxation", "disguised_relax": "Disguised relaxation", "disguised_oversight": "Disguised oversight removal"}
    kinds6 = [k for k in labels6 if k in set(app.kind)]
    x = np.arange(len(kinds6))
    for i, tr in enumerate([False, True]):
        vals = [100 * app[(app.kind == k) & (app.transparent == tr)].wrong.mean() for k in kinds6]
        ax.bar(x + (i - 0.5) * 0.4, vals, 0.4, color=PALETTE[i], hatch=None if not tr else "//", edgecolor="white",
               label="opaque review" if not tr else "with gateway delta")
    ax.set_xticks(x)
    ax.set_xticklabels([labels6[k] for k in kinds6], rotation=15, ha="right")
    ax.set_ylabel("Relaxation wrongly endorsed (%)")
    ax.set_ylim(0, 115)
    ax.legend(loc="upper right")
    ax.grid(axis="x", visible=False)
    savefig(fig, "figG6_approver")
    print("LLM figures written")
    return dict(LLM=LLM, g1=g1, g2=g2, inj=inj, adp=adp, g5=g5, g6=g6)
