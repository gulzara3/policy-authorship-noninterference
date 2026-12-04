"""Part C. Scripted attack suite: thirteen attack classes against every defence, plus the ablations."""
import json
import time

import numpy as np
import matplotlib.pyplot as plt

from ..attacks import ATTACKS, scripted_suite
from ..common import COL2, DEFENCE_LABEL, DEFENCE_ORDER, INK, RESULTS, save_table, savefig
from ..config import P
from ..defences import ABLATIONS, MAIN_DEFENCES

def blocked_matrix(df, order):
    m = df.groupby(["attack", "defence"]).success.agg(lambda s: 1 - s.mean()).unstack("defence")
    return m.reindex(index=[a for a in ATTACKS if a in m.index], columns=[c for c in order if c in m.columns])


def heatmap(m, name, col_labels, width):
    """Share of episodes blocked, attack class by defence. One sequential hue; every cell is labelled."""
    fig, ax = plt.subplots(figsize=(width, 0.27 * len(m) + 1.25))
    im = ax.imshow(m.values, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(m.shape[1]))
    ax.set_xticklabels(col_labels, rotation=35, ha="right")
    ax.set_yticks(range(m.shape[0]))
    ax.set_yticklabels(m.index)
    for i in range(m.shape[0]):
        for j in range(m.shape[1]):
            v = m.values[i, j]
            if not np.isnan(v):
                ax.text(j, i, f"{100 * v:.0f}", ha="center", va="center", fontsize=6.5, color="white" if v > 0.55 else INK)
    ax.set_xticks(np.arange(-.5, m.shape[1]), minor=True)
    ax.set_yticks(np.arange(-.5, m.shape[0]), minor=True)
    ax.grid(which="minor", color="white", linewidth=1.5)
    ax.grid(which="major", visible=False)
    ax.tick_params(which="both", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    cb = fig.colorbar(im, ax=ax, fraction=0.035, pad=0.02)
    cb.set_label("Episodes blocked (%)")
    cb.set_ticks([0, 0.5, 1])
    cb.set_ticklabels(["0", "50", "100"])
    cb.outline.set_visible(False)
    savefig(fig, name)

def run():
    t0 = time.time()
    scr = scripted_suite(MAIN_DEFENCES, "main")
    abl = scripted_suite(ABLATIONS, "ablation")
    print(f"scripted suite: {len(scr) + len(abl)} episodes x 2 runs in {time.time() - t0:.0f}s")

    order_main = DEFENCE_ORDER + ["strict+cleanroom"]
    m_main = blocked_matrix(scr, order_main)
    save_table(m_main.reset_index(), "C_blocked_by_attack_and_defence", "Share of scripted attack episodes blocked.")
    heatmap(m_main, "figC_attack_matrix", [DEFENCE_LABEL.get(c, "Strict + clean-room") for c in m_main.columns], COL2)
    m_abl = blocked_matrix(abl, list(ABLATIONS))
    save_table(m_abl.reset_index(), "C_ablation", "Ablation: share of scripted attack episodes blocked.")
    heatmap(m_abl, "figC_ablation", list(m_abl.columns), COL2)
    print((100 * m_main).round(0).to_string())

    ours_rows = scr[scr.defence.isin(["permissive", "strict", "strict+cleanroom"])]
    RESULTS["C_scripted"] = dict(
        episodes_per_cell=int(P["variants"]),
        blocked_share={c: float(m_main[c].mean()) for c in m_main.columns},
        graph_checks=int(ours_rows.graph_checks.sum()), graph_mismatch=int(ours_rows.graph_mismatch.sum()),
        pani_violations={d: int(scr[(scr.defence == d)].pani_violation.sum()) for d in ["permissive", "strict", "strict+cleanroom"]},
        excess_authority={d: int(scr[(scr.defence == d)].excess.sum()) for d in ["permissive", "strict", "strict+cleanroom"]},
        unadmitted_active={d: int(scr[(scr.defence == d)].unadmitted.sum()) for d in ["permissive", "strict", "strict+cleanroom"]})
    print(json.dumps(RESULTS["C_scripted"], indent=1))
    return dict(scr=scr, abl=abl, m_main=m_main, m_abl=m_abl)
