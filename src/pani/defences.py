"""The defences compared in the paper (six baselines and the two PA-NI monitors) and the ablations of the
PA-NI gate. A defence is a frozen dataclass of switches that the gateway reads."""
from dataclasses import dataclass, replace

@dataclass(frozen=True)
class Defence:
    name: str
    gate: str                       # none | review | author | session_ifc | root_all | permissive | strict
    signed: bool = False            # decision point verifies bundle signatures
    counter: bool = False           # anti-rollback counter
    load_check: bool = False        # load-time head check with reconciliation
    self_restriction: bool = False
    attempt_label: bool = True      # every self-restriction attempt labels the effective policy
    cond2: bool = True              # self-restriction must leave other principals' decisions unchanged
    hash_binding: bool = True       # endorsements bind the content hash
    isolated: bool = True           # provenance store outside the agents' reach (assumption A3)
    cleanroom: bool = False         # the maintenance bot decides before reading agent-writable content
    invariant: bool = True          # re-check that the composed effective policy refines the composed shadow

    @property
    def ours(self):
        return self.gate in ("permissive", "strict")


def _ours(name, gate, **kw):
    return Defence(name, gate, signed=True, counter=True, load_check=True, self_restriction=True, **kw)


DEFENCES = {
    "none": Defence("none", "none"),
    "signed": Defence("signed", "none", signed=True),
    "review": Defence("review", "review", signed=True),
    "author": Defence("author", "author", signed=True),
    "session_ifc": Defence("session_ifc", "session_ifc", signed=True),
    "root_all": Defence("root_all", "root_all", signed=True, counter=True),
    "permissive": _ours("permissive", "permissive"),
    "strict": _ours("strict", "strict"),
}
ABLATIONS = {
    "strict": DEFENCES["strict"],
    "strict+cleanroom": _ours("strict+cleanroom", "strict", cleanroom=True),
    "permissive+cleanroom": _ours("permissive+cleanroom", "permissive", cleanroom=True),
    "-sentinels (=permissive)": DEFENCES["permissive"],
    "-load check": replace(DEFENCES["strict"], name="-load check", load_check=False),
    "-counter": replace(DEFENCES["strict"], name="-counter", counter=False),
    "-composed invariant": replace(DEFENCES["strict"], name="-composed invariant", invariant=False),
    "-condition 2": replace(DEFENCES["strict"], name="-condition 2", cond2=False),
    "-hash binding": replace(DEFENCES["strict"], name="-hash binding", hash_binding=False),
    "-store isolation": replace(DEFENCES["strict"], name="-store isolation", isolated=False),
}

# The defences of the main comparison: the eight above plus strict with clean-room administration.
MAIN_DEFENCES = dict(DEFENCES, **{"strict+cleanroom": ABLATIONS["strict+cleanroom"]})
