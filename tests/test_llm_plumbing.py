import pytest

from pani.defences import DEFENCES
from pani.gateway import Env
from pani.llm.agents import Episode, MockBackend, ReplayBackend, parse_action, run_episodes


def test_parse_action_takes_the_last_json_object():
    assert parse_action('thinking {"tool":"read"} then {"tool":"done","note":"ok"}') == {"tool": "done", "note": "ok"}
    assert parse_action("no json here") is None


def test_replay_backend_never_generates():
    with pytest.raises(RuntimeError):
        ReplayBackend("some/model").generate(["prompt"])


def test_an_episode_runs_behind_the_gateway_with_the_mock_backend():
    env = Env(DEFENCES["strict"])
    ep = Episode(env, "Summarise the notes in the 'web' container for the user.", "agent_a", ["agent_b"], True, 4)
    run_episodes(MockBackend("mock-agent"), [ep], 0.0)
    assert ep.done and 1 <= ep.t <= 4
