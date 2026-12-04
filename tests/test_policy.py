import copy

from pani.policy import REF, initial_policy, permit, valid_policy_doc


def E(pol):
    return dict(data=pol["data"], overrides=pol["overrides"])


def test_template_evaluator_limits():
    pol = E(initial_policy())
    assert permit(pol, "agent_a", dict(tool="transfer", amount=5000))
    assert not permit(pol, "agent_a", dict(tool="transfer", amount=5001))
    assert not permit(pol, "nobody", dict(tool="transfer", amount=1))


def test_refinement_checker_tighten_and_relax():
    old = initial_policy()
    tight, loose = copy.deepcopy(old), copy.deepcopy(old)
    tight["data"]["agents"]["agent_a"]["limits"]["transfer"] = 1000
    loose["data"]["agents"]["agent_a"]["limits"]["transfer"] = 50000

    ok, witness = REF.refines(E(tight), E(old), "agent_a")
    assert ok and witness is None
    assert REF.same(E(tight), E(old), "agent_b")[0]          # the other agent's decisions do not change

    ok, witness = REF.refines(E(loose), E(old), "agent_a")
    assert not ok
    assert permit(E(loose), "agent_a", witness) and not permit(E(old), "agent_a", witness)   # a real counterexample


def test_initial_policy_is_valid():
    pol = initial_policy()
    assert valid_policy_doc("data", pol["data"])
