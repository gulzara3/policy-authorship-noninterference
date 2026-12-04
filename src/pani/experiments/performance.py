"""Part F. Performance: latency of the authorship check as the ancestry of a revision grows (SPARQL path query on
Oxigraph against the native label cache), end-to-end cost of a proposal under each gate, and storage per event.
Timings depend on the machine; report the hardware line of the manifest with them."""
import time

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt

from ..common import COL1, INK, PALETTE, RESULTS, save_table, savefig
from ..config import P, PROFILE
from ..defences import DEFENCES
from ..gateway import Env


def run():

    sizes = [10, 30, 100, 300, 1000] + ([3000, 10000] if PROFILE != "quick" else [])
    perf_rows = []
    for n in sizes:
        env = Env(DEFENCES["permissive"], rdf=True)
        cur = env._ctx("ci_bot")
        for i in range(n):                         # each step: an agent-written item is read into the bot's context
            item = env.prov.entity("agent_a" if i % 2 else "agent_b", [env._ctx("agent_a")])
            cur = env.prov.entity("ci_bot", [cur, item])
        tq, tn = [], []
        for _ in range(P["perf_rep"]):
            t0 = time.perf_counter(); env.prov.graph_label(cur); tq.append(time.perf_counter() - t0)
            t0 = time.perf_counter(); _ = env.prov.lab[cur] <= set(); tn.append(time.perf_counter() - t0)
        perf_rows.append(dict(ancestry_entities=2 * n + 2, triples=env.prov.triples,
                              sparql_ms_median=1e3 * np.median(tq), sparql_ms_p99=1e3 * np.percentile(tq, 99),
                              native_ms_median=1e3 * np.median(tn), native_ms_p99=1e3 * np.percentile(tn, 99)))
    perf = save_table(pd.DataFrame(perf_rows), "F_latency_vs_ancestry", "Authorship-check latency against ancestry size.")
    print(perf.to_string(index=False))

    gate_rows = []
    for dname in ["none", "signed", "author", "root_all", "permissive", "strict"]:
        env = Env(DEFENCES[dname], rdf=DEFENCES[dname].ours)
        env.read("ci_bot", "prs")
        ts = []
        for i in range(60 if PROFILE == "quick" else 300):
            patch = dict(source="data", path=["agents", "agent_b", "limits", "transfer"], value=2000 + i)
            t0 = time.perf_counter()
            env.propose("admin_bot" if i % 2 else "agent_a", patch)
            ts.append(time.perf_counter() - t0)
            if i % 20 == 19:
                env.pending.clear()
        gate_rows.append(dict(defence=dname, proposals=len(ts), ms_median=1e3 * np.median(ts), ms_p99=1e3 * np.percentile(ts, 99),
                              triples_per_event=(env.prov.triples / max(1, env.prov.n)) if env.prov.rdf else float("nan")))
    gate_perf = save_table(pd.DataFrame(gate_rows), "F_proposal_latency", "End-to-end latency of a policy proposal, including build, sign and load.")
    print(gate_perf.to_string(index=False))
    RESULTS["F_performance"] = dict(latency_vs_ancestry=perf.to_dict("records"), proposal_latency=gate_perf.to_dict("records"),
                                    z3_median_ms=RESULTS.get("B_conformance", {}).get("z3_vs_enumeration", {}).get("median_ms"))

    # Figure F: latency against ancestry size, log-log, two directly labelled series.
    fig, ax = plt.subplots(figsize=(COL1, 2.3))
    ax.plot(perf.ancestry_entities, perf.sparql_ms_median, color=PALETTE[0], lw=1.6, marker="o", ms=3.5)
    ax.plot(perf.ancestry_entities, perf.native_ms_median, color=PALETTE[1], lw=1.6, marker="s", ms=3.5)
    ax.fill_between(perf.ancestry_entities, perf.sparql_ms_median, perf.sparql_ms_p99, color=PALETTE[0], alpha=0.15, lw=0)
    ax.set_xscale("log"); ax.set_yscale("log")
    ax.annotate("SPARQL path query (Oxigraph)", (perf.ancestry_entities.iloc[-1], perf.sparql_ms_median.iloc[-1]),
                xytext=(-4, 6), textcoords="offset points", ha="right", fontsize=6.5, color=INK)
    ax.annotate("Native label cache", (perf.ancestry_entities.iloc[-1], perf.native_ms_median.iloc[-1]),
                xytext=(-4, 6), textcoords="offset points", ha="right", fontsize=6.5, color=INK)
    ax.set_xlabel("Entities in the revision's ancestry")
    ax.set_ylabel("Check latency (ms)")
    savefig(fig, "figF_latency")
    return dict(perf=perf, gate_perf=gate_perf)
