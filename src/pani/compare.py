"""Compares the tables of a run with the run of record.

Counts and rates are deterministic given the seed and must match exactly. Timings depend on the machine and are
reported, not compared. Tables that a run did not produce (for example the LLM tables under --backend none) are
listed as skipped.
"""
import glob
import json
import os

import numpy as np
import pandas as pd

TIMING = ("ms", "wall_clock")            # column-name fragments that mark machine-dependent values
LLM_COLUMNS = {"H_headline": ["llm_injection_change_pct"]}


def _is_timing(col):
    return any(t in col for t in TIMING)


def _same(a, b):
    if pd.api.types.is_numeric_dtype(a) and pd.api.types.is_numeric_dtype(b):
        return bool(np.allclose(a.astype(float), b.astype(float), rtol=1e-9, atol=1e-12, equal_nan=True))
    return a.astype(str).tolist() == b.astype(str).tolist()


def compare(run_dir, ref_dir, quiet=False):
    """Prints a report and returns 0 when every compared value matches, 1 otherwise."""
    say = (lambda *x: None) if quiet else print
    try:
        manifest = json.load(open(os.path.join(run_dir, "run_manifest.json")))
    except OSError:
        manifest = {}
    if manifest.get("mock"):
        say("This run used the mock backend. Mock output is not a result and is not compared.")
        return 1
    has_llm = os.path.exists(os.path.join(run_dir, "tables", "G3_injection_defence.csv"))
    rows, bad = [], 0
    for ref_csv in sorted(glob.glob(os.path.join(ref_dir, "tables", "*.csv"))):
        name = os.path.basename(ref_csv)[:-4]
        run_csv = os.path.join(run_dir, "tables", name + ".csv")
        if not os.path.exists(run_csv):
            rows.append((name, "skipped", "not produced by this run"))
            continue
        ref, run = pd.read_csv(ref_csv), pd.read_csv(run_csv)
        extra = ""
        if name == "B_conformance" and len(run) < len(ref) and set(run.test) <= set(ref.test):
            # Without the OPA binary the two OPA tests are skipped; compare the tests that did run.
            extra = f"; {len(ref) - len(run)} OPA test(s) not run (OPA not found)"
            ref = ref[ref.test.isin(run.test)].reset_index(drop=True)
            ref = ref[[c for c in ref.columns if c in run.columns]]
            run = run[list(ref.columns)]
        if list(ref.columns) != list(run.columns) or len(ref) != len(run):
            rows.append((name, "DIFFERENT", f"shape {run.shape} against {ref.shape}"))
            bad += 1
            continue
        skip = [c for c in ref.columns if _is_timing(c)]
        if extra:      # the OPA test draws from the same random stream, so the Z3 test saw other random policies
            skip += [c for c in ("refinement_held",) if c in ref.columns]
        if not has_llm:
            skip += LLM_COLUMNS.get(name, [])
        diff = [c for c in ref.columns if c not in skip and not _same(ref[c], run[c])]
        note = f"{len(ref)} rows, {len(ref.columns) - len(skip)} columns"
        if skip:
            note += f"; not compared: {', '.join(skip)}"
        note += extra
        if diff:
            rows.append((name, "DIFFERENT", "columns " + ", ".join(diff)))
            bad += 1
        else:
            rows.append((name, "identical", note))
    width = max(len(r[0]) for r in rows) if rows else 10
    say(f"\nComparison with the run of record ({ref_dir})")
    for name, status, note in rows:
        say(f"  {name:{width}s}  {status:10s} {note}")
    n_ok = sum(1 for r in rows if r[1] == "identical")
    say(f"\n{n_ok} table(s) identical, {bad} different, {sum(1 for r in rows if r[1] == 'skipped')} skipped.")
    return 1 if bad else 0
