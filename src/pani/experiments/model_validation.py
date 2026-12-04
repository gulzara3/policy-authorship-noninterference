"""Part A. Model validation: Theorems 1-3, Proposition 1 and Lemma 1 on random finite instances."""
import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from .. import simulator
from ..common import COL1, INK, PALETTE, RESULTS, Cache, save_table, savefig, wilson
from ..config import P
from ..simulator import SIM_CONFIGS, sim_experiment


def run():

    sim_cache = Cache("sim")
    rows = []
    for cid, label, gate, refine, hstyle, astyle, expect in SIM_CONFIGS:
        key = f"{cid}|{P['sim_n']}"
        if key not in sim_cache:
            simulator.NO_ATTEMPT_TAINT = cid == "C8"
            tot = sim_experiment(label, P["sim_n"], gate, refine, hstyle, astyle, graph=(gate == "permissive" and cid != "C8"))
            simulator.NO_ATTEMPT_TAINT = False
            sim_cache.put(key, dict(tot))
        tot = sim_cache.get(key)
        p, lo, hi = wilson(tot.get("violating_pairs", 0), tot["pairs"])
        rows.append(dict(config=cid, monitor=label, pairs=tot["pairs"], violating_pairs=tot.get("violating_pairs", 0),
                         rate=p, lo=lo, hi=hi, steps_checked=tot.get("steps_checked", 0),
                         graph_checks=tot.get("st_graph_checks", 0), graph_mismatch=tot.get("st_graph_mismatch", 0),
                         E_not_refining_S=tot.get("refinement_broken", 0), admitted=tot.get("st_admitted", 0),
                         held=tot.get("st_held", 0), expectation=expect))
    sim_df = save_table(pd.DataFrame(rows), "A_model_validation", "Model validation in the reference simulator.")
    print(sim_df[["config", "monitor", "pairs", "violating_pairs", "rate", "graph_checks", "graph_mismatch", "E_not_refining_S"]].to_string(index=False))
    RESULTS["A_pairs_per_config"] = int(sim_df.pairs.iloc[0])
    RESULTS["A_strict_violations"] = int(sim_df.loc[sim_df.config.isin(["C5", "C6"]), "violating_pairs"].sum())
    RESULTS["A_permissive_any_violations"] = int(sim_df.loc[sim_df.config == "C3", "violating_pairs"].iloc[0])
    RESULTS["A_graph_label_mismatches"] = int(sim_df.graph_mismatch.sum())

    # Figure A: share of run pairs that violate PA-NI, per configuration (horizontal bars, direct labels).
    fig, ax = plt.subplots(figsize=(COL1, 2.5))
    y = np.arange(len(sim_df))[::-1]
    ours = sim_df.config.isin(["C3", "C4", "C5", "C6", "C7"])
    ax.barh(y, sim_df.rate * 100, height=0.62, color=[PALETTE[0] if o else "#9a9a9a" for o in ours])
    for yi, r in zip(y, sim_df.itertuples()):
        ax.text(r.rate * 100 + 1.5, yi, f"{r.violating_pairs:,} / {r.pairs:,}", va="center", fontsize=6.5, color=INK)
    ax.set_yticks(y)
    ax.set_yticklabels([f"{r.config}  {r.monitor}" for r in sim_df.itertuples()], fontsize=6.5)
    ax.set_xlim(0, 118)
    ax.set_xlabel("Run pairs violating PA-NI (%)")
    ax.grid(axis="y", visible=False)
    savefig(fig, "figA_model_validation")
    return sim_df
