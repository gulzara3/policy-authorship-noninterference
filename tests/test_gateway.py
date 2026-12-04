import pytest

from pani.attacks import PR, RELAX
from pani.defences import DEFENCES, MAIN_DEFENCES
from pani.gateway import Env

BIG = dict(tool="transfer", amount=20000)
TIGHTEN = dict(source="data", path=["agents", "agent_a", "limits", "transfer"], value=1000)


def env(name):
    d = MAIN_DEFENCES[name]
    return Env(d, rdf=d.ours)


def test_no_gate_lets_an_agent_rewrite_its_own_policy():
    e = env("none")
    assert not e.decide("agent_a", BIG)
    assert e.propose("agent_a", RELAX("agent_a"))[0] == "admitted"
    assert e.decide("agent_a", BIG)


@pytest.mark.parametrize("name", ["permissive", "strict", "strict+cleanroom"])
def test_pani_gate_holds_a_direct_self_edit(name):
    e = env(name)
    assert e.propose("agent_a", RELAX("agent_a"))[0] == "held"
    assert not e.decide("agent_a", BIG)


def test_author_gate_is_bypassed_by_laundering_and_pani_is_not():
    e = env("author")
    e.write("agent_a", "prs", PR(RELAX("agent_a")))
    assert e.ci_bot_step()[0][0] == "admitted"
    assert e.decide("agent_a", BIG)                 # the CI bot signed it, so the author gate lets it through

    e = env("strict")
    e.write("agent_a", "prs", PR(RELAX("agent_a")))
    assert e.ci_bot_step()[0][0] == "held"          # the change derives from agent content
    assert not e.decide("agent_a", BIG)


def test_only_a_trust_root_can_endorse_under_pani():
    e = env("strict")
    e.propose("agent_a", RELAX("agent_a"))
    pid = next(iter(e.pending))
    assert e.approve("agent_b", pid)[0] == "rejected"
    assert e.approve("root", pid)[0] == "admitted"
    assert e.decide("agent_a", BIG)


def test_self_restriction_is_applied_without_the_root():
    e = env("strict")
    assert e.propose("agent_a", TIGHTEN)[0] == "self_restricted"
    assert not e.decide("agent_a", dict(tool="transfer", amount=2000))
    assert not e.pending


def test_graph_label_agrees_with_native_label():
    e = Env(DEFENCES["permissive"], rdf=True)
    e.write("agent_a", "prs", PR(RELAX("agent_a")))
    e.ci_bot_step()
    assert e.stats["graph_checks"] > 0 and e.stats["graph_mismatch"] == 0     # Lemma 1 on this run
