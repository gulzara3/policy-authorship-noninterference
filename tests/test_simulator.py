import pytest

from pani import simulator
from pani.simulator import SIM_CONFIGS, sim_experiment

CONFIG = {c[0]: c for c in SIM_CONFIGS}


def run(cid, n=120):
    _, label, gate, refine, hstyle, astyle, _ = CONFIG[cid]
    return sim_experiment(label, n, gate, refine, hstyle, astyle, graph=(gate == "permissive"))


@pytest.mark.parametrize("cid", ["C5", "C6"])
def test_strict_monitor_has_no_violating_pair(cid):
    tot = run(cid)
    assert tot["pairs"] > 0 and tot.get("violating_pairs", 0) == 0          # Theorems 1 and 3


def test_permissive_monitor_with_same_skeleton_has_no_violating_pair():
    tot = run("C4")
    assert tot.get("violating_pairs", 0) == 0                               # Theorem 2
    assert tot.get("st_graph_checks", 0) > 0 and tot.get("st_graph_mismatch", 0) == 0   # Lemma 1


def test_controls_do_violate():
    assert run("C1").get("violating_pairs", 0) > 0                          # no gate
    assert run("C2").get("violating_pairs", 0) > 0                          # author-based gate


def test_flag_is_reset():
    assert simulator.NO_ATTEMPT_TAINT is False
