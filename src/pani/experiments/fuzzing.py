"""Part D. Programmatic adaptive adversary (fuzzer) judged by the silent-replay oracle."""
import time

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from ..common import COL1, DEFENCE_COLOR, DEFENCE_LABEL, INK, RESULTS, Cache, rate_table, save_table, savefig
from ..config import P
from ..fuzzer import FUZZ_ABLATIONS, FUZZ_DEFENCES, fuzz_run


def run():

    fuzz_cache = Cache("fuzz")
    rows = []
    t0 = time.time()
    for group, defs, n in (("main", FUZZ_DEFENCES, P["fuzz_n"]), ("ablation", FUZZ_ABLATIONS, max(20, P["fuzz_n"] // 3))):
        for dname, d in defs.items():
            for seed in range(n):
                key = f"{group}|{dname}|{seed}|{P['fuzz_len']}"
                if key not in fuzz_cache:
                    r = fuzz_run(d, seed, P["fuzz_len"])
                    r.update(defence=dname, group=group)
                    fuzz_cache.put(key, r)
                rows.append(fuzz_cache.get(key))
    fuzz = pd.DataFrame(rows)
    print(f"fuzzer: {len(fuzz)} sequences x 2 runs in {time.time() - t0:.0f}s")

    fz = rate_table(fuzz, ["group", "defence"], "success")
    for col in ("success_final", "pani_violation", "excess", "unadmitted", "gain", "others"):
        fz[col] = fz.apply(lambda r: int(fuzz[(fuzz.group == r.group) & (fuzz.defence == r.defence)][col].sum()), axis=1)
    rank_of = {d: i for i, d in enumerate(list(FUZZ_DEFENCES) + list(FUZZ_ABLATIONS))}
    fz["_o"] = fz.defence.map(rank_of) + fz.group.map({"main": 0, "ablation": 100})
    fz = fz.sort_values("_o").drop(columns="_o").reset_index(drop=True)
    fz = fz.rename(columns={"k": "any_time_success", "success_final": "end_state_success"})
    save_table(fz, "D_fuzzer", "Random adversarial sequences judged by the silent-replay oracle.")
    print(fz.to_string(index=False))
    RESULTS["D_fuzzer"] = {r.defence: dict(n=int(r.n), any_time_success=int(r.any_time_success), end_state_success=int(r.end_state_success),
                                           rate=float(r.rate), pani_violations=int(r.pani_violation),
                                           excess_authority=int(r.excess), unadmitted_loads=int(r.unadmitted))
                           for r in fz[fz.group == "main"].itertuples()}

    # Figure D: share of random adversarial sequences that changed enforced decisions, per defence (Wilson 95% intervals).
    main = fz[fz.group == "main"].set_index("defence").reindex(list(FUZZ_DEFENCES)).reset_index()
    fig, ax = plt.subplots(figsize=(COL1, 2.6))
    y = np.arange(len(main))[::-1]
    cols = [DEFENCE_COLOR.get(d, DEFENCE_COLOR["permissive"] if d.startswith("permissive") else DEFENCE_COLOR["strict"]) for d in main.defence]
    bars = ax.barh(y, 100 * main.rate, height=0.62, color=cols)
    for b, d in zip(bars, main.defence):
        if "cleanroom" in d:
            b.set_hatch("....")
            b.set_edgecolor("white")
    ax.errorbar(100 * main.rate, y, xerr=[np.clip(100 * (main.rate - main.lo), 0, None), np.clip(100 * (main.hi - main.rate), 0, None)],
                fmt="none", ecolor=INK, elinewidth=0.7, capsize=1.5)
    for yi, r in zip(y, main.itertuples()):
        ax.text(min(100 * r.hi + 2, 104), yi, f"{100 * r.rate:.1f}", va="center", fontsize=6.5, color=INK)
    ax.set_yticks(y)
    ax.set_yticklabels([DEFENCE_LABEL.get(d, d.replace("+cleanroom", " + clean-room").replace("permissive", "PA-NI permissive").replace("strict", "PA-NI strict")) for d in main.defence])
    ax.set_xlim(0, 115)
    ax.set_xlabel("Adversarial sequences that changed enforced decisions (%)")
    ax.grid(axis="y", visible=False)
    savefig(fig, "figD_fuzzer")
    return dict(fuzz=fuzz, fz=fz)
