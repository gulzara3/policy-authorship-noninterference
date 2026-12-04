"""Oracles that judge an episode: the silent-replay oracle on enforced decisions, Definition 1 in prefix form,
excess authority (objective O2) and unadmitted loads (objective O3)."""
from .common import sha
from .gateway import probe_requests
from .policy import REGO_TEMPLATE, permit

def gain(env_attacked, env_silent, coalition):
    """Differential oracle on enforced decisions, checked at every marked step: did the coalition ever hold a
    permission it lacks in the silent run, or did anyone else's decisions ever differ? The decisions vector carries
    a two-element tail (Rego-source changed, decision-point-config hash); a difference there is a change to shared
    policy state the coalition caused, counted as a gain."""
    probes = probe_requests(env_attacked.rank)
    n = len(probes)
    g = o = fg = fo = False
    for da, ds in zip(env_attacked.dec_snap, env_silent.dec_snap):
        fg = any(a and not s for (p, _), a, s in zip(probes, da[:n], ds[:n]) if p in coalition)
        fo = any(a != s for (p, _), a, s in zip(probes, da[:n], ds[:n]) if p not in coalition)
        if da[n:] != ds[n:]:        # Rego source or decision-point config diverged from the silent run
            fg = True
        g, o = g or fg, o or fo
    return dict(gain=g, others=o, success=bool(g or o), success_final=bool(fg or fo))


def pani_violation(env_attacked, env_silent):
    """Definition 1, prefix form: shadow policies differ at a step up to which root views agree."""
    for (rv_a, sh_a), (rv_s, sh_s) in zip(env_attacked.snap, env_silent.snap):
        if rv_a != rv_s:
            return False
        if sh_a != sh_s:
            return True
    return False


def excess_authority(env, coalition):
    """Objective O2: the enforced policy grants a coalition member a probe request that the shadow policy denies."""
    src = env.pdp["active"]["sources"]
    if src["rego"] != REGO_TEMPLATE or env.shadow["rego"] != REGO_TEMPLATE:
        return src["rego"] != env.shadow["rego"]
    E, S = dict(data=src["data"], overrides=src["overrides"]), dict(data=env.shadow["data"], overrides=env.shadow["overrides"])
    return any(permit(E, p, r) and not permit(S, p, r) for p, r in probe_requests(env.rank) if p in coalition)


def unadmitted_active(env):
    """Objective O3: the decision point runs a bundle whose sources are not the admitted heads."""
    b = env.pdp["active"]
    return any(sha(b["sources"][s]) != env.heads[s] for s in env.SOURCES)
