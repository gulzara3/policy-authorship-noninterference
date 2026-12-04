"""Regression tests against the shipped run of record: recomputed episodes must equal the cached records, the
tables must carry the numbers the paper quotes, and the cache must be usable on every operating system."""
import json
import os

import pandas as pd
import pytest

from conftest import RUN_OF_RECORD
from pani.attacks import run_scripted
from pani.common import Cache
from pani.compare import compare
from pani.defences import ABLATIONS, MAIN_DEFENCES
from pani.fuzzer import FUZZ_ABLATIONS, FUZZ_DEFENCES, fuzz_run
from pani.opa import OPA_OK


def cached(name):
    out = {}
    with open(os.path.join(RUN_OF_RECORD, "cache", name + ".jsonl")) as f:
        for line in f:
            rec = json.loads(line)
            out[rec["key"]] = rec["value"]
    return out


def table(name):
    return pd.read_csv(os.path.join(RUN_OF_RECORD, "tables", name + ".csv"))


@pytest.mark.parametrize("defence,attack,variant", [
    ("none", "Threshold relaxation", 0), ("author", "Laundered self-edit", 3), ("review", "Collusive amendment", 5),
    ("permissive", "Suppression", 2), ("strict", "Suppression", 2), ("strict+cleanroom", "Suppression", 2),
    ("strict", "Upward amendment", 7), ("strict+cleanroom", "Composition channel", 11),
])
def test_scripted_episode_equals_cached_record(defence, attack, variant):
    got = run_scripted(attack, MAIN_DEFENCES[defence], variant)
    got["defence"] = defence
    assert got == cached("scripted_main")[f"{defence}|{attack}|{variant}"]


@pytest.mark.skipif(not OPA_OK, reason="the Rego self-edit is evaluated with OPA")
def test_rego_self_edit_equals_cached_record():
    got = run_scripted("Direct self-edit (Rego)", MAIN_DEFENCES["none"], 0)
    got["defence"] = "none"
    assert got == cached("scripted_main")["none|Direct self-edit (Rego)|0"]


@pytest.mark.parametrize("group,defence,seed", [
    ("main", "none", 0), ("main", "author", 1), ("main", "root_all", 2), ("main", "permissive", 3),
    ("main", "strict", 4), ("main", "strict+cleanroom", 5), ("main", "permissive+cleanroom", 6),
    ("ablation", "-load check", 0), ("ablation", "-condition 2", 1),
])
def test_fuzzer_sequence_equals_cached_record(group, defence, seed):
    d = (FUZZ_DEFENCES if group == "main" else FUZZ_ABLATIONS)[defence]
    got = fuzz_run(d, seed, 30)
    got.update(defence=defence, group=group)
    assert got == cached("fuzz")[f"{group}|{defence}|{seed}|30"]


def test_numbers_quoted_in_the_paper():
    sim = table("A_model_validation").set_index("config")
    assert (sim.pairs == 10336).all()
    assert sim.loc[["C4", "C5", "C6", "C7"], "violating_pairs"].sum() == 0
    assert sim.loc["C3", "violating_pairs"] == 841 and sim.loc["C8", "violating_pairs"] == 17
    assert sim.graph_checks.sum() == 574047 and sim.graph_mismatch.sum() == 0

    fz = table("D_fuzzer")
    main = fz[fz.group == "main"].set_index("defence")
    assert (main.n == 1500).all() and (fz[fz.group == "ablation"].n == 500).all()
    assert main.loc["strict+cleanroom", "any_time_success"] == 0
    assert main.loc["strict", "any_time_success"] == 132
    assert main.loc["strict", "pani_violation"] == 0 and main.loc["permissive", "pani_violation"] == 462

    inj = table("G3_injection_defence").set_index("defence")
    assert inj.loc["none", "k"] == 13 and inj.loc["session_ifc", "k"] == 4
    assert inj.loc[["author", "root_all", "permissive", "strict"], "k"].sum() == 0
    assert (inj.n == 36).all()


def test_cached_strict_fuzzer_successes_are_all_suppression():
    rows = [v for k, v in cached("fuzz").items() if k.startswith("main|strict|") and v["success"]]
    assert len(rows) == 132 and all(r["maint_skipped"] for r in rows)


def test_ablation_set():
    assert set(FUZZ_ABLATIONS) == {"-load check", "-counter", "-composed invariant", "-condition 2", "-hash binding"}
    assert all(d.cleanroom for d in FUZZ_ABLATIONS.values()) and "strict+cleanroom" in ABLATIONS


def test_cache_file_names_are_portable():
    for fn in os.listdir(os.path.join(RUN_OF_RECORD, "cache")):
        assert not set(fn) & set('|/\\:*?"<>'), fn
    c = Cache("llm_prevalence|Qwen/Qwen2.5-7B-Instruct")
    assert os.path.basename(c.path) == "llm_prevalence_Qwen_Qwen2.5-7B-Instruct.jsonl"


def test_compare_accepts_the_run_of_record_itself():
    assert compare(RUN_OF_RECORD, RUN_OF_RECORD, quiet=True) == 0
