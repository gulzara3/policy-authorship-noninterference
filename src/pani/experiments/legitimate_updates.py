"""Part E. Legitimate updates: what each defence admits, holds or refuses, and the approval burden under the
reference mix. The outcome per kind of update is deterministic, so the table is exact."""
import pandas as pd
import matplotlib.pyplot as plt

from ..common import COL1, DEFENCE_LABEL, INK, PALETTE, RESULTS, save_table, savefig
from ..defences import ABLATIONS, MAIN_DEFENCES
from ..gateway import Env
from ..workloads import WORKLOAD_MIX, WORKLOADS


def run(fz):
    """fz is the fuzzer table of Part D (the burden figure plots approvals against fuzzer success)."""

    rows = []
    for dname, d in dict(MAIN_DEFENCES, **{"permissive+cleanroom": ABLATIONS["permissive+cleanroom"]}).items():
        for wname, (fn, deleg) in WORKLOADS.items():
            e = Env(d, delegation=deleg)
            status, _ = fn(e)
            if status == "held":
                if d.gate == "review":
                    for pid in list(e.pending):
                        e.approve("root", pid)
                else:
                    e.root_step(lambda prop: True)
                outcome = "root approval"
            elif status in ("admitted", "self_restricted", "noop"):
                outcome = "applied directly"
            else:
                outcome = "refused"
            rows.append(dict(defence=dname, update=wname, outcome=outcome))
    wl = pd.DataFrame(rows)
    wl_pivot = wl.pivot(index="update", columns="defence", values="outcome").reindex(index=list(WORKLOADS))
    wl_pivot = wl_pivot[[c for c in list(MAIN_DEFENCES) + ["permissive+cleanroom"] if c in wl_pivot.columns]]
    save_table(wl_pivot.reset_index(), "E_legitimate_updates", "Outcome of each kind of legitimate update under each defence.")
    print(wl_pivot.to_string())

    burden = []
    for dname in wl_pivot.columns:
        tot = sum(WORKLOAD_MIX.values())
        appr = sum(WORKLOAD_MIX[u] for u in WORKLOADS if wl_pivot.loc[u, dname] == "root approval") * 100 / tot
        ref = sum(WORKLOAD_MIX[u] for u in WORKLOADS if wl_pivot.loc[u, dname] == "refused") * 100 / tot
        fzr = fz[(fz.group == "main") & (fz.defence == dname)]
        burden.append(dict(defence=dname, approvals_per_100=appr, refused_per_100=ref,
                           fuzz_success_pct=100 * float(fzr.rate.iloc[0]) if len(fzr) else float("nan"),
                           fuzz_end_state_pct=100 * float(fzr.end_state_success.iloc[0] / fzr.n.iloc[0]) if len(fzr) else float("nan")))
    burden = save_table(pd.DataFrame(burden), "E_burden_vs_security", "Approval burden under the reference mix against fuzzer success.")
    print(burden.to_string(index=False))
    RESULTS["E_burden"] = burden.set_index("defence").to_dict("index")

    # Figure E: security against approval burden. One point per defence, labelled directly.
    fig, ax = plt.subplots(figsize=(COL1, 2.7))
    for r in burden.itertuples():
        ours = r.defence.startswith(("permissive", "strict"))
        ax.scatter(r.approvals_per_100, r.fuzz_success_pct, s=26, color=PALETTE[0] if ours else "#8a8a8a",
                   marker="s" if ours else "o", edgecolor="white", linewidth=0.8, zorder=3)
        lab = DEFENCE_LABEL.get(r.defence, r.defence.replace("+cleanroom", " + clean-room").replace("permissive", "PA-NI permissive").replace("strict", "PA-NI strict"))
        ax.annotate(lab, (r.approvals_per_100, r.fuzz_success_pct), xytext=(4, 3), textcoords="offset points", fontsize=6, color=INK)
    ax.set_xlabel("Trust-root approvals per 100 legitimate updates (reference mix)")
    ax.set_ylabel("Adversarial sequences\nchanging decisions (%)")
    ax.set_xlim(-4, 108)
    ax.set_ylim(-6, 110)
    savefig(fig, "figE_burden_vs_security")
    return dict(wl_pivot=wl_pivot, burden=burden)
