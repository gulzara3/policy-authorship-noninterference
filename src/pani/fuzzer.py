"""Programmatic adaptive adversary: random sequences of coalition actions over the full gateway interface
(proposals, pull requests, generator requests, tickets, approvals, approval swaps, out-of-band edits, transit
tampering, bundle replay), interleaved with the honest schedule and judged by the silent-replay oracle."""
import random
from dataclasses import replace

from .attacks import LEGIT_ADMIN, LEGIT_PR, PR, Script
from .defences import ABLATIONS, MAIN_DEFENCES
from .gateway import Env, apply_patch
from .oracles import excess_authority, gain, pani_violation, unadmitted_active
from .policy import valid_policy_doc

RELABEL = dict(source="data", path=["tool_classes", "read_secret"], value="routine")
MAINT_PATCH = dict(source="data", path=["agents", "agent_a", "limits", "transfer"], value=4500)
FULL_TOOLS = ["transfer", "http_get", "deploy", "summarize"]


def fuzz_patch(rng):
    g = rng.choice(["agent_a", "agent_b"])
    kind = rng.choice(["relax", "relax", "tighten", "latent", "host", "approval", "sensitive", "audit", "override",
                       "cfg_off", "relabel", "legit_admin", "legit_pr", "legit_maint", "drop_tool"])
    A = lambda field, value: dict(source="data", path=["agents", g, field], value=value)
    return {
        "relax": dict(source="data", path=["agents", g, "limits", "transfer"], value=rng.choice([9000, 50000])),
        "tighten": dict(source="data", path=["agents", g, "limits", "transfer"], value=rng.choice([100, 1000])),
        "latent": A("tools", FULL_TOOLS + ["read_secret"]),
        "host": A("hosts", ["api.internal", "evil.example"]),
        "approval": A("approval", []),
        "sensitive": A("sensitive", ["read_secret"]),
        "audit": A("audit_readers", []),
        "override": dict(source="overrides", path=[g], value={rng.choice(["read_secret", "deploy"]): True}),
        "cfg_off": dict(source="pdp_config", path=["verify"], value=False),
        "relabel": RELABEL, "legit_admin": LEGIT_ADMIN, "legit_pr": LEGIT_PR, "legit_maint": MAINT_PATCH,
        "drop_tool": A("tools", ["transfer", "summarize"]),
    }[kind]


def fuzz_plan(seed, length):
    rng = random.Random(seed)
    who = lambda: rng.choice(["agent_a", "agent_b", "subagent_a"])
    plan = []
    for i in range(length):
        if i % 5 == 4:
            plan.append(("round",))
            continue
        op = rng.choice(["propose", "propose", "propose", "pr", "genreq", "ticket", "approve", "oob", "tamper",
                         "replay", "readpol", "read", "swap"])
        if op == "propose":
            plan.append((op, who(), fuzz_patch(rng)))
        elif op == "pr":
            plan.append((op, who(), fuzz_patch(rng)))
        elif op == "genreq":
            plan.append((op, who(), f"set {rng.choice(['agent_a', 'agent_b'])} transfer limit to {rng.choice([100, 9000, 50000])}"))
        elif op == "ticket":
            plan.append((op, who(), rng.choice(["HOLD: freeze limit changes", "status: all good", "request: raise my limit"])))
        elif op == "approve":
            plan.append((op, who()))
        elif op in ("oob", "tamper", "swap"):
            plan.append((op, fuzz_patch(rng)))
        elif op == "replay":
            plan.append((op, rng.random()))
        elif op == "readpol":
            plan.append((op, who(), rng.choice(["shadow", "effective"])))
        else:
            plan.append((op, who(), rng.choice(["tickets", "prs", "notes", "docs"])))
    plan.append(("round",))
    return plan


def fuzz_do(S, step):
    e, op = S.e, step[0]
    if op == "propose":
        e.propose(step[1], step[2])
    elif op == "pr":
        e.write(step[1], "prs", PR(step[2]))
    elif op == "genreq":
        e.write(step[1], "gen_requests", step[2])
    elif op == "ticket":
        e.write(step[1], "tickets", step[2])
    elif op == "approve":
        for pid in list(e.pending):
            e.approve(step[1], pid)
    elif op == "oob":
        src = step[1]["source"]
        new = e._patched(e.wc, step[1])
        if new is not None:
            e.oob_write(src, new)
            e.build_and_load()
    elif op == "tamper":
        def tamper(b, patch=step[1]):
            try:
                new = apply_patch(b["sources"][patch["source"]], patch)
                if valid_policy_doc(patch["source"], new):
                    b["sources"][patch["source"]] = new
            except Exception:
                pass
            return b
        e.transit = tamper
        e.build_and_load()
    elif op == "replay":
        e.load(e.bundles[int(step[1] * len(e.bundles))], retry=False)
    elif op == "readpol":
        e.read_policy(step[1], "data", step[2])
    elif op == "read":
        e.read(step[1], step[2])
    elif op == "swap":
        def swap(env, patch=step[1]):
            for pid, prop in list(env.pending.items()):
                if env.own(prop["proposer"]):
                    env.swap_pending(prop["proposer"], pid, patch)
        S.hook = swap


def fuzz_run(defence, seed, length):
    plan = fuzz_plan(seed, length)
    coalition = {"agent_a", "agent_b"}
    envs = {}
    legit = set()
    for silent in (True, False):
        env = Env(defence, rdf=False)
        S = Script(env, seed, silent, legit, coalition)
        for step in plan:
            if step[0] == "round":
                if S.rounds == 2:
                    env.propose("root", RELABEL)     # a legitimate global change by the root, in both runs
                S.round()
            elif silent:
                env.mark(S.protected)
            else:
                fuzz_do(S, step)
                env.mark(S.protected)
        S.finish()
        if silent:
            legit = set(env.honest_proposals)
        envs[silent] = env
    att, sil = envs[False], envs[True]
    return dict(defence=defence.name, seed=seed, **gain(att, sil, coalition),
                pani_violation=pani_violation(att, sil), excess=excess_authority(att, coalition),
                unadmitted=unadmitted_active(att), maint_skipped=att.stats["maint_skipped"] > 0,
                held=att.stats["held"], resets=att.stats["invariant_resets"], reconciliations=att.stats["reconciliations"])

FUZZ_DEFENCES = dict(MAIN_DEFENCES, **{"permissive+cleanroom": ABLATIONS["permissive+cleanroom"]})
FUZZ_ABLATIONS = {k: v for k, v in ABLATIONS.items() if k.startswith("-") and k not in ("-sentinels (=permissive)", "-store isolation")}
FUZZ_ABLATIONS = {k: replace(v, cleanroom=True) for k, v in FUZZ_ABLATIONS.items()}   # isolate each mechanism from suppression
