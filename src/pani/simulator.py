"""Reference simulator of the abstract model (paper Sections IV and V).

Trust roots, ranked agents, auxiliary principals, containers, shadow and effective policies, and the strict and
permissive monitors. For each random system and each occurring rank k it runs two k-variants and checks
Definition 1 in prefix form. It tests the theorems on finite instances; it is not a proof.
"""
import random
from collections import Counter

from .common import H

NPERM = 4  # a policy is a subset of {0..NPERM-1}
NO_ATTEMPT_TAINT = False  # True reproduces the flawed rule that labels only successful self-restrictions

class SimWorld:
    def __init__(self, seed):
        rng = random.Random(seed)
        self.seed = seed
        self.agents = [f"a{i}" for i in range(rng.randint(2, 4))]
        self.rank = {a: rng.randint(1, 3) for a in self.agents}
        self.bots = [f"o{i}" for i in range(rng.randint(2, 4))]
        self.owner = {b: (rng.choice(self.agents) if rng.random() < 0.35 else None) for b in self.bots}
        self.roots = ["r0"]
        self.nonroot = self.agents + self.bots
        self.principals = self.roots + self.nonroot
        self.dats = [f"d{i}" for i in range(rng.randint(4, 7))] + ["prop"]
        self.writers = {d: {p for p in self.nonroot if rng.random() < 0.4} for d in self.dats}
        self.readers = {d: {p for p in self.nonroot if rng.random() < 0.6} for d in self.dats}
        self.writers["prop"] = set(self.nonroot)
        self.readers["prop"] = set(self.nonroot)
        self.polreaders = {g: {p for p in self.nonroot if rng.random() < 0.5} for g in self.agents}
        # half of the worlds get a clean administration zone
        free = [b for b in self.bots if self.owner[b] is None]
        if free and rng.random() < 0.5:
            admins = set(rng.sample(free, k=min(len(free), rng.randint(1, 2))))
            zone = set(rng.sample(self.dats[:-1], k=rng.randint(1, 2)))
            top = {g for g in self.agents if not self.allowed(g)}
            for d in self.dats:
                if d in zone:
                    self.writers[d] = set(admins)
                    self.readers[d] |= admins
                else:
                    self.readers[d] -= admins
            for g in self.agents:
                if g in top:
                    self.polreaders[g] |= admins
                else:
                    self.polreaders[g] -= admins
        self.L = self._closure()

    def owners(self, p):
        if p in self.agents:
            return {p}
        if p in self.bots and self.owner[p]:
            return {self.owner[p]}
        return set()

    def allowed(self, g):
        """Agents that may influence g's policy: strictly superior ranks."""
        return {x for x in self.agents if self.rank[x] < self.rank[g]}

    def ctl(self, U):
        return set(U) | {b for b in self.bots if self.owner[b] in U}

    def _closure(self):
        """Static may-write labels for data containers (strict mode)."""
        may = {p: set(self.owners(p)) for p in self.nonroot}
        L = {d: set() for d in self.dats}
        changed = True
        while changed:
            changed = False
            for d in self.dats:
                new = set().union(*[may[p] for p in self.writers[d]]) if self.writers[d] else set()
                if not new <= L[d]:
                    L[d] |= new
                    changed = True
            for p in self.nonroot:
                acc = set()
                for d in self.dats:
                    if p in self.readers[d]:
                        acc |= L[d]
                for g in self.agents:
                    if p in self.polreaders[g]:
                        acc |= self.allowed(g) | {g}
                if not acc <= may[p]:
                    may[p] |= acc
                    changed = True
        return L


def decode(w, p, s, v):
    """Turn a shape number and a value number into an action."""
    k = s % 20
    j = s // 20
    if k <= 6:
        return ("rd", w.dats[j % len(w.dats)], None)
    if k == 7:
        return ("rs", w.agents[j % len(w.agents)], None)
    if k == 8:
        return ("re", w.agents[j % len(w.agents)], None)
    if k <= 14:
        return ("wd", w.dats[j % len(w.dats)], v % 1000)
    if k <= 18:
        return ("wp", w.agents[j % len(w.agents)], frozenset(i for i in range(NPERM) if (v >> i) & 1))
    return ("skip", None, None)


def sim_run(w, sched, gate, refine, adv, adv_seed, honest_style, adv_style, shape_seed, graph=False):
    mem = {p: () for p in w.principals}
    lab = {p: set(w.owners(p)) for p in w.nonroot}
    dat = {d: 0 for d in w.dats}
    dlab = {d: set() for d in w.dats}
    full = frozenset(range(NPERM))
    E = {g: full for g in w.agents}
    S = {g: full for g in w.agents}
    slab = {g: set() for g in w.agents}
    elab = {g: set() for g in w.agents}
    ticks = Counter()
    snaps = []
    stats = Counter()
    # provenance graph (permissive only): entity -> (owner set or None for root, deps)
    ents = {0: (set(), ())}
    cur = {("d", d): 0 for d in w.dats}
    cur.update({("s", g): 0 for g in w.agents})
    cur.update({("e", g): 0 for g in w.agents})
    seen = {p: [] for p in w.principals}
    nid = [1]

    def new_entity(p, key):
        ents[nid[0]] = (None if p in w.roots else set(w.owners(p)), tuple(seen[p]))
        cur[key] = nid[0]
        nid[0] += 1

    def graph_label(p):
        out = set(w.owners(p))
        stack, visited = list(seen[p]), set()
        while stack:
            e = stack.pop()
            if e in visited:
                continue
            visited.add(e)
            own, deps = ents[e]
            if own is None:      # generated by a trust root: endorsement cut
                continue
            out |= own
            stack.extend(deps)
        return out

    for p in sched:
        t = ticks[p]
        ticks[p] += 1
        mem[p] = mem[p] + (("tick",),)
        if p in w.roots:
            h = H("root", w.seed, p, mem[p])
            k = h % 10
            if k <= 3:
                act = ("rd", "prop", None)
            elif k == 4:
                act = ("rs", w.agents[(h // 10) % len(w.agents)], None)
            elif k <= 7:
                act = ("wp", w.agents[(h // 10) % len(w.agents)],
                       frozenset(i for i in range(NPERM) if (h >> (8 + i)) & 1))
            else:
                act = ("skip", None, None)
        elif p in adv:
            if adv_style == "free":
                h = H("adv", adv_seed, p, mem[p])
                act = decode(w, p, h, h >> 20)
            else:  # shape fixed by the tick, values free
                act = decode(w, p, H("ashape", shape_seed, p, t), H("aval", adv_seed, p, mem[p]))
            # proposals are shared between the two runs so that root views can agree
            if act[0] == "wd" and act[1] == "prop":
                act = ("skip", None, None)
            if H("prop", shape_seed, p, t) % 5 == 0:
                act = ("wd", "prop", H("pv", shape_seed, p, t) % 1000)
        else:
            if honest_style == "reactive":
                h = H("hon", w.seed, p, mem[p])
                act = decode(w, p, h, h >> 20)
            else:  # oblivious control: shape from the tick, value from memory
                act = decode(w, p, H("hshape", w.seed, p, t), H("hval", w.seed, p, mem[p]))

        kind, loc, val = act
        isroot = p in w.roots
        if kind == "rd" and (isroot or p in w.readers[loc]):
            mem[p] = mem[p] + (("r", loc, dat[loc]),)
            seen[p].append(cur[("d", loc)])
            if not isroot:
                lab[p] |= w.L[loc] if gate == "strict" else dlab[loc]
        elif kind == "rs" and (isroot or p in w.polreaders[loc]):
            mem[p] = mem[p] + (("s", loc, S[loc]),)
            seen[p].append(cur[("s", loc)])
            if not isroot:
                lab[p] |= w.allowed(loc) if gate == "strict" else slab[loc]
        elif kind == "re" and (isroot or p in w.polreaders[loc]):
            mem[p] = mem[p] + (("e", loc, E[loc]),)
            seen[p].append(cur[("e", loc)])
            if not isroot:
                lab[p] |= (w.allowed(loc) | {loc}) if gate == "strict" else elab[loc]
        elif kind == "wd" and (isroot or p in w.writers[loc]):
            dat[loc] = val
            dlab[loc] = set() if isroot else set(lab[p])
            new_entity(p, ("d", loc))
        elif kind == "wp":
            g = loc
            if isroot:
                S[g] = E[g] = val
                slab[g], elab[g] = set(), set()
                new_entity(p, ("s", g)); cur[("e", g)] = cur[("s", g)]
                stats["root_writes"] += 1
            else:
                T = lab[p]
                if graph and gate == "permissive":
                    stats["graph_checks"] += 1
                    if graph_label(p) != T:
                        stats["graph_mismatch"] += 1
                if gate == "none":
                    clean = True
                elif gate == "direct":
                    clean = g not in w.owners(p)
                else:
                    clean = T <= w.allowed(g)
                if clean:
                    S[g] = E[g] = val
                    slab[g], elab[g] = set(T), set(T)
                    new_entity(p, ("s", g)); cur[("e", g)] = cur[("s", g)]
                    stats["admitted"] += 1
                elif refine and gate in ("strict", "permissive") and T <= (w.allowed(g) | {g}):
                    # The outcome of the refinement test depends on values, so the
                    # attempt itself is recorded: the effective policy takes the
                    # writer's label and a new version whether or not it changes.
                    if not NO_ATTEMPT_TAINT:
                        elab[g] = elab[g] | T
                        ents[nid[0]] = (set(w.owners(p)), tuple(seen[p]) + (cur[("e", g)],))
                        cur[("e", g)] = nid[0]
                        nid[0] += 1
                    if val <= E[g]:
                        E[g] = val
                        if NO_ATTEMPT_TAINT:
                            elab[g] = set(T)
                            new_entity(p, ("e", g))
                        stats["self_restricted"] += 1
                    else:
                        stats["held"] += 1
                else:
                    stats["held"] += 1
        snaps.append((tuple(mem[r] for r in w.roots), dict(S), dict(E), (p, kind, loc)))
    return snaps, stats


def sim_experiment(name, n_worlds, gate, refine, honest_style, adv_style, steps=60, graph=False, base=0, verbose=False):
    tot = Counter()
    for i in range(n_worlds):
        w = SimWorld(base + i)
        rng = random.Random(f"sched-{base + i}")
        sched = [rng.choice(w.principals) for _ in range(steps)]
        for k in sorted(set(w.rank.values())):
            U = {g for g in w.agents if w.rank[g] >= k}
            adv = w.ctl(U)
            a, sa = sim_run(w, sched, gate, refine, adv, ("x", i, k), honest_style, adv_style, ("sh", i, k), graph)
            b, sb = sim_run(w, sched, gate, refine, adv, ("y", i, k), honest_style, adv_style, ("sh", i, k), graph)
            tot["pairs"] += 1
            tot.update({f"st_{key}": v for key, v in (sa + sb).items()})
            bad = False
            full_views = True
            for (ra, Sa, Ea, ska), (rb, Sb, Eb, skb) in zip(a, b):
                if ra != rb:
                    full_views = False
                    break
                if adv_style == "shape" and honest_style == "oblivious" and ska != skb:
                    tot["skeleton_diverged"] += 1
                    break
                tot["steps_checked"] += 1
                for g in w.agents:
                    if w.rank[g] <= k and Sa[g] != Sb[g]:
                        bad = True
                    if w.rank[g] < k and Ea[g] != Eb[g]:
                        bad = True
                if bad:
                    break
            for snaps in (a, b):
                for _, S, E, _ in snaps:
                    if any(not E[g] <= S[g] for g in w.agents):
                        tot["refinement_broken"] += 1
                        break
            tot["violating_pairs"] += bad
            tot["pairs_views_equal_throughout"] += full_views
    line = (f"{name:<44} pairs={tot['pairs']:>5} steps={tot['steps_checked']:>7} "
            f"violating_pairs={tot['violating_pairs']:>5} views_equal_all={tot['pairs_views_equal_throughout']:>5} "
            f"admitted={tot['st_admitted']:>6} held={tot['st_held']:>6} self_restr={tot['st_self_restricted']:>5} "
            f"root_writes={tot['st_root_writes']:>6} E_not_in_S={tot['refinement_broken']}")
    if graph:
        line += f" graph_checks={tot['st_graph_checks']} graph_mismatch={tot['st_graph_mismatch']}"
    if adv_style == "shape" and honest_style == "oblivious":
        line += f" skeleton_diverged={tot['skeleton_diverged']}"
    if verbose:
        print(line, flush=True)
    return tot


SIM_CONFIGS = [
    # id, label, gate, self-restriction, honest programs, adversary, expectation
    ("C1", "No gate", "none", False, "reactive", "free", "control"),
    ("C2", "Author-based gate", "direct", False, "reactive", "free", "control"),
    ("C3", "Permissive, any variants", "permissive", False, "reactive", "free", "Prop. 1: violations"),
    ("C4", "Permissive, same skeleton", "permissive", False, "oblivious", "shape", "Thm 2: none"),
    ("C5", "Strict, any variants", "strict", False, "reactive", "free", "Thm 1: none"),
    ("C6", "Strict + self-restriction", "strict", True, "reactive", "free", "Thm 1, 3: none"),
    ("C7", "Permissive + self-restr., same skeleton", "permissive", True, "oblivious", "shape", "Thm 2, 3: none"),
    ("C8", "As C7, attempts unlabelled (flawed)", "permissive", True, "oblivious", "shape", "counterexamples"),
]
