"""Runs the evaluation, Part A to Part H, in the order of the paper. Importing this module fixes the run
configuration (see pani.config), so set the PANI_* environment variables first or use `python -m pani`."""
import os

import pandas as pd

from . import __version__
from .config import BACKEND, MODELS, OUT, PROFILE
from .opa import OPA_INFO, OPA_OK


def banner(text):
    print("\n" + "=" * 100 + "\n" + text + "\n" + "=" * 100, flush=True)


def run_all():
    from .experiments import (conformance, fuzzing, legitimate_updates, llm_agents, model_validation, performance,
                              scripted, summary)
    for sub in ("", "cache", "figures", "tables"):
        os.makedirs(os.path.join(OUT, sub), exist_ok=True)
    print(f"pani {__version__}  profile={PROFILE}  backend={BACKEND}  models={MODELS if BACKEND != 'none' else '-'}")
    print(f"output -> {OUT}")
    print("OPA    -> " + (OPA_INFO if OPA_OK else "not found; OPA-specific checks are skipped (python -m pani fetch-opa)"))

    banner("Part A. Model validation with the reference simulator")
    model_validation.run()
    banner("Part B. Conformance tests of the prototype")
    conformance.run()
    banner("Part C. Scripted attack suite")
    c = scripted.run()
    banner("Part D. Programmatic adaptive adversary (fuzzer)")
    d = fuzzing.run()
    banner("Part E. Legitimate updates and approval burden")
    legitimate_updates.run(d["fz"])
    banner("Part F. Performance")
    performance.run()
    if BACKEND == "none":
        banner("Part G. LLM-agent experiments: skipped (backend none)")
        inj = pd.DataFrame(columns=["defence", "rate"])
    else:
        banner(f"Part G. LLM-agent experiments (backend {BACKEND})")
        inj = llm_agents.run()["inj"]
    banner("Part H. Summary, headline table and run manifest")
    summary.run(c["m_main"], d["fz"], inj)
    return OUT
