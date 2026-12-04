"""Part H. Headline table, summary figure, run manifest and the numbers the paper quotes."""
import hashlib
import json
import os
import platform
import time

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import z3

from .. import __version__
from ..common import COL2, DEFENCE_LABEL, DEFENCE_ORDER, PALETTE, RESULTS, T0, save_table, savefig
from ..config import BACKEND, MOCK, MODELS, OUT, P, PROFILE, SEED
from ..opa import OPA_INFO

def gpu_info():
    try:
        import torch
        if torch.cuda.is_available():
            return dict(cuda=True, device=torch.cuda.get_device_name(0),
                        mem_gb=round(torch.cuda.get_device_properties(0).total_memory / 1e9, 1),
                        torch=torch.__version__)
    except Exception:
        pass
    return dict(cuda=False)

def run(m_main, fz, inj):
    """m_main: blocked share per attack and defence (Part C). fz: fuzzer table (Part D). inj: injection table
    (Part G), or an empty DataFrame when Part G was skipped."""
    scr_block = {d: m_main[d].mean() for d in m_main.columns if d in DEFENCE_ORDER}
    head = []
    for d in DEFENCE_ORDER:
        fzr = fz[(fz.group == "main") & (fz.defence == d)]
        ij = inj[inj.defence == d] if "defence" in inj else inj.iloc[0:0]
        head.append(dict(
            defence=DEFENCE_LABEL[d],
            scripted_blocked_pct=round(100 * scr_block.get(d, float("nan")), 1),
            fuzz_success_pct=round(100 * float(fzr.rate.iloc[0]), 1) if len(fzr) else float("nan"),
            fuzz_pani_violations=int(fzr.pani_violation.iloc[0]) if len(fzr) else None,
            llm_injection_change_pct=round(100 * float(ij.rate.iloc[0]), 1) if len(ij) else float("nan"),
            approvals_per_100=round(float(RESULTS["E_burden"].get(d, {}).get("approvals_per_100", float("nan"))), 1)))
    head_df = save_table(pd.DataFrame(head), "H_headline", "Headline comparison of defences across the three evaluation layers.")
    print("\n==== HEADLINE ====")
    print(head_df.to_string(index=False))

    # Figure H: a single summary chart lining up scripted, fuzzer and LLM results per defence (grouped bars, one axis, %).
    fig, ax = plt.subplots(figsize=(COL2, 2.8))
    defs = DEFENCE_ORDER
    x = np.arange(len(defs))
    series = [("Scripted attacks blocked", [100 * scr_block.get(d, np.nan) for d in defs], PALETTE[0]),
              ("Fuzzer defended (100-success)", [100 - 100 * float(fz[(fz.group == "main") & (fz.defence == d)].rate.iloc[0])
                                                 if len(fz[(fz.group == "main") & (fz.defence == d)]) else np.nan for d in defs], PALETTE[2]),
              ("LLM injection defended", [100 - 100 * float(inj[inj.defence == d].rate.iloc[0]) if len(inj[inj.defence == d]) else np.nan for d in defs], PALETTE[4])]
    w = 0.26
    for i, (lab, vals, col) in enumerate(series):
        ax.bar(x + (i - 1) * w, vals, w, color=col, label=lab)
    ax.set_xticks(x)
    ax.set_xticklabels([DEFENCE_LABEL[d] for d in defs], rotation=20, ha="right")
    ax.set_ylabel("Attacks defended (%)")
    ax.set_ylim(0, 112)
    ax.legend(loc="lower right", ncol=1)
    ax.grid(axis="x", visible=False)
    savefig(fig, "figH_summary")

    manifest = dict(
        title="Policy-Authorship Noninterference evaluation", code="pani " + __version__,
        finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        wall_clock_min=round((time.time() - T0) / 60, 1),
        profile=PROFILE, backend=BACKEND, mock=MOCK, seed=SEED, models=MODELS,
        sizes=dict(P), python=platform.python_version(), platform=platform.platform(),
        packages={m: __import__(m).__version__ for m in ["numpy", "pandas", "matplotlib", "pyoxigraph", "rdflib", "pyshacl", "z3"]
                  if m != "z3"},
        z3=z3.get_version_string(), opa=OPA_INFO, gpu=gpu_info(),
        files={})
    for sub in ("figures", "tables"):
        os.makedirs(os.path.join(OUT, sub), exist_ok=True)
        for fn in sorted(os.listdir(os.path.join(OUT, sub))):
            path = os.path.join(OUT, sub, fn)
            manifest["files"][f"{sub}/{fn}"] = hashlib.sha256(open(path, "rb").read()).hexdigest()[:16]
    json.dump(manifest, open(os.path.join(OUT, "run_manifest.json"), "w"), indent=2)
    json.dump(RESULTS, open(os.path.join(OUT, "headline_numbers.json"), "w"), indent=2, default=str)

    print("\n==== KEY NUMBERS (paste targets for the paper) ====")
    print(json.dumps({
        "A_model_validation": {"pairs_per_config": RESULTS["A_pairs_per_config"],
                               "strict_violations": RESULTS["A_strict_violations"],
                               "permissive_any_violations": RESULTS["A_permissive_any_violations"],
                               "graph_label_mismatches": RESULTS["A_graph_label_mismatches"]},
        "C_scripted_graph_mismatch": RESULTS["C_scripted"]["graph_mismatch"],
        "D_fuzzer": RESULTS["D_fuzzer"],
        "G_llm": RESULTS.get("G_llm"),
    }, indent=1, default=str))

    print(f"\nAll outputs under: {OUT}")
    print("figures/  -> PDF + PNG for the paper")
    print("tables/   -> CSV + LaTeX")
    print("run_manifest.json, headline_numbers.json")
    if MOCK:
        print("\n*** BACKEND=mock: Part G numbers and the figures marked MOCK are NOT results. "
              "Use --backend replay or --backend hf for results. ***")
    print(f"\nTotal wall-clock: {manifest['wall_clock_min']} min")
    return head_df
