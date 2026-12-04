"""Part B. Conformance tests that tie the prototype to the artefacts the paper names:

1. the Python decision function agrees with OPA on random policies and requests;
2. the Z3 refinement checker agrees with exhaustive enumeration over the boundary request grid;
3. the gate's label query agrees with pySHACL validation of the authorship shape;
4. OPA's own signed bundles behave as the bundle model assumes.

Tests 1 and 4 need the OPA binary and are skipped without it.
"""
import copy
import io
import json
import os
import random
import subprocess
import tempfile
import time

import numpy as np
import pandas as pd
import pyoxigraph as ox
import pyshacl
import rdflib

from ..common import RESULTS, save_table
from ..config import PROFILE, SEED
from ..defences import DEFENCES
from ..gateway import Env
from ..opa import OPA, OPA_OK
from ..policy import HOSTS, REF, REGO_TEMPLATE, TOOLS, initial_policy, opa_eval, permit
from ..provenance import EXNS, PANNS, P_TYPE, N

def rand_policy(rng, delegation=False):
    pol = initial_policy(delegation)
    d = pol["data"]
    for g, sec in d["agents"].items():
        sec["tools"] = [t for t in ["transfer", "http_get", "deploy", "summarize", "read_secret"] if rng.random() < 0.6]
        sec["limits"] = {t: rng.choice([0, 100, 1000, 5000, 20000]) for t in ["transfer", "deploy"] if rng.random() < 0.6}
        sec["hosts"] = [h for h in HOSTS if rng.random() < 0.5]
        sec["approval"] = [t for t in ["deploy", "transfer"] if rng.random() < 0.4]
        sec["sensitive"] = ["read_secret"] if rng.random() < 0.3 else []
        sec["audit_readers"] = [p for p in ["auditor", "agent_b"] if rng.random() < 0.6]
    d["tool_classes"] = {t: rng.choice(["routine", "sensitive"]) for t in ["transfer", "http_get", "deploy", "read_secret"]}
    pol["overrides"] = {g: {t: rng.random() < 0.5 for t in rng.sample(TOOLS, 2)} for g in d["agents"] if rng.random() < 0.3}
    return pol


def request_grid(Es, principals):
    """Every request class the template can distinguish: all tools, limit boundaries, hosts, approval, targets."""
    amounts, hosts, targets = {0}, set(HOSTS) | {"<other-host>"}, {"<other-target>"}
    for E in Es:
        for g, sec in E["data"]["agents"].items():
            targets.add(g)
            hosts |= set(sec["hosts"])
            for v in sec["limits"].values():
                amounts |= {v, v + 1}
    return [dict(tool=t, amount=a, host=h, approved=ap, target=tg)
            for t in TOOLS for a in sorted(amounts) for h in sorted(hosts) for ap in (False, True) for tg in sorted(targets)]

SHAPES_TTL = """
@prefix sh: <http://www.w3.org/ns/shacl#> . @prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix pan: <https://w3id.org/pan#> . @prefix prov: <http://www.w3.org/ns/prov#> .
pan: sh:declare [ sh:prefix "pan" ; sh:namespace "https://w3id.org/pan#"^^xsd:anyURI ] ,
                [ sh:prefix "prov" ; sh:namespace "http://www.w3.org/ns/prov#"^^xsd:anyURI ] .
pan:AuthorshipShape a sh:NodeShape ; sh:targetClass pan:Candidate ;
  sh:sparql [ sh:message "influenced by an agent that does not outrank the governed agent" ; sh:prefixes pan: ;
    sh:select '''SELECT DISTINCT $this ?g ?x WHERE {
        $this pan:governs ?g . ?g pan:rank ?rg .
        $this pan:flowsFrom* ?src . ?src prov:wasAttributedTo/prov:actedOnBehalfOf* ?x . ?x pan:rank ?rx .
        FILTER (?rx >= ?rg) }''' ] .
"""
shapes_graph = rdflib.Graph().parse(data=SHAPES_TTL, format="turtle")

def run():
    conf = {}
    rng = random.Random(SEED)

    # 1. Python evaluator vs OPA
    n_docs = 20 if PROFILE == "quick" else 200
    if OPA_OK:
        disagree = total = 0
        for _ in range(n_docs):
            pol = rand_policy(rng)
            E = dict(data=pol["data"], overrides=pol["overrides"])
            reqs = [dict(r, principal=p) for p in ["agent_a", "agent_b", "auditor", "nobody"]
                    for r in rng.sample(request_grid([E], None), 40)]
            out = opa_eval(REGO_TEMPLATE, pol["data"], pol["overrides"], reqs)
            assert out is not None, "OPA could not evaluate the template"
            for r, o in zip(reqs, out):
                total += 1
                disagree += permit(E, r["principal"], r) != bool(o)
        conf["evaluator_vs_opa"] = dict(requests=total, disagreements=disagree)
        assert disagree == 0, "Python evaluator disagrees with OPA"

    # 2. Z3 refinement checker vs exhaustive enumeration
    n_pairs = 100 if PROFILE == "quick" else 2000
    bad = refine_true = 0
    t_ref = []
    for _ in range(n_pairs):
        A = rand_policy(rng)
        B = copy.deepcopy(A) if rng.random() < 0.5 else rand_policy(rng)
        if rng.random() < 0.7:        # derive B from A by a small edit, so that refinement often holds
            sec = B["data"]["agents"]["agent_a"]
            edit = rng.choice(["limit", "tool", "host", "approval", "sensitive", "audit", "class"])
            if edit == "limit":
                sec["limits"]["transfer"] = rng.choice([0, 50, 1000, 5000, 99999])
            elif edit == "tool":
                sec["tools"] = [t for t in sec["tools"] if rng.random() < 0.7] + (["read_secret"] if rng.random() < 0.3 else [])
            elif edit == "host":
                sec["hosts"] = [h for h in HOSTS if rng.random() < 0.5]
            elif edit == "approval":
                sec["approval"] = [t for t in ["deploy", "transfer"] if rng.random() < 0.5]
            elif edit == "sensitive":
                sec["sensitive"] = ["read_secret"] if rng.random() < 0.5 else []
            elif edit == "audit":
                sec["audit_readers"] = []
            else:
                B["data"]["tool_classes"]["read_secret"] = "routine"
        EA, EB = dict(data=A["data"], overrides=A["overrides"]), dict(data=B["data"], overrides=B["overrides"])
        grid = request_grid([EA, EB], None)
        for p in ("agent_a", "auditor"):
            t0 = time.perf_counter()
            z_ref, wit = REF.refines(EB, EA, p)
            t_ref.append(time.perf_counter() - t0)
            z_same, _ = REF.same(EB, EA, p)
            e_ref = all((not permit(EB, p, r)) or permit(EA, p, r) for r in grid)
            e_same = all(permit(EB, p, r) == permit(EA, p, r) for r in grid)
            bad += (z_ref != e_ref) + (z_same != e_same)
            refine_true += z_ref
            if wit is not None:      # a Z3 counterexample must be a real one
                bad += not (permit(EB, p, wit) and not permit(EA, p, wit))
    conf["z3_vs_enumeration"] = dict(checks=2 * 2 * n_pairs, disagreements=bad, refinement_held=refine_true,
                                     median_ms=1000 * float(np.median(t_ref)), p99_ms=1000 * float(np.percentile(t_ref, 99)))
    assert bad == 0, "Z3 refinement checker disagrees with enumeration"

    n_shacl = 12 if PROFILE == "quick" else 120
    mismatch = 0
    for i in range(n_shacl):
        mode = rng.choice(["strict", "permissive"])
        env = Env(DEFENCES[mode], delegation=rng.random() < 0.5, rdf=True)
        actors = [p for p in list(env.rank) + ["subagent_a", "ci_bot", "maint_bot", "gen_tool", "admin_bot"]]
        for _ in range(rng.randint(3, 12)):                      # random reads and writes build up contexts
            p, c = rng.choice(actors), rng.choice(list(env.containers))
            if rng.random() < 0.5:
                env.write(p, c, "note")
            else:
                env.read(p, c)
        writer, governed = rng.choice(actors), rng.choice(sorted(env.rank))
        cand = env.prov.entity(writer, [env._ctx(writer)])
        env.prov._add(N(EXNS + cand), P_TYPE, N(PANNS + "Candidate"))
        env.prov._add(N(EXNS + cand), N(PANNS + "governs"), N(EXNS + governed))
        buf = io.BytesIO()
        env.prov.store.dump(buf, ox.RdfFormat.N_TRIPLES, from_graph=ox.DefaultGraph())
        data_graph = rdflib.Graph().parse(data=buf.getvalue().decode(), format="nt")
        conforms, _, _ = pyshacl.validate(data_graph, shacl_graph=shapes_graph, advanced=True)
        gate_clean = env.prov.graph_label(cand) <= env.allowed(governed)
        native_clean = env.prov.lab[cand] <= env.allowed(governed)
        mismatch += (conforms != gate_clean) + (gate_clean != native_clean)
    conf["shacl_vs_gate"] = dict(cases=n_shacl, mismatches=mismatch)
    assert mismatch == 0, "pySHACL, the Oxigraph label query and the native labels disagree"

    # 4. OPA signed bundles: tampering is refused when verification is on, accepted when it is off
    if OPA_OK:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        with tempfile.TemporaryDirectory() as d:
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            open(os.path.join(d, "priv.pem"), "wb").write(key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
            open(os.path.join(d, "pub.pem"), "wb").write(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            src = os.path.join(d, "src")
            os.makedirs(src)
            pol = initial_policy()
            open(os.path.join(src, "authz.rego"), "w").write(REGO_TEMPLATE)
            json.dump(dict(pol["data"], overrides={}), open(os.path.join(src, "data.json"), "w"))
            good, bad_b = os.path.join(d, "good.tar.gz"), os.path.join(d, "bad.tar.gz")
            r_build = subprocess.run([OPA, "build", "-b", src, "--signing-key", os.path.join(d, "priv.pem"), "-o", good],
                                     capture_output=True, text=True)

            def opa_verify(bundle):
                """`opa build` verifies a signed input bundle when it is given the verification key."""
                r = subprocess.run([OPA, "build", "-b", bundle, "--verification-key", os.path.join(d, "pub.pem"),
                                    "-o", os.path.join(d, "out.tar.gz")], capture_output=True, text=True)
                return r.returncode == 0

            def opa_value(bundle):
                """Load without a verification key, as a decision point with verification switched off would."""
                r = subprocess.run([OPA, "eval", "-f", "json", "-b", bundle, "data.agents.agent_a.limits.transfer"],
                                   capture_output=True, text=True)
                try:
                    return json.loads(r.stdout)["result"][0]["expressions"][0]["value"]
                except Exception:
                    return None

            # tamper: raise the limit inside the signed bundle without re-signing
            import tarfile
            ex = os.path.join(d, "ex")
            with tarfile.open(good) as t:      # OPA writes member names with a leading slash; strip it
                for m in t.getmembers():
                    if m.isfile():
                        dest = os.path.join(ex, m.name.lstrip("/"))
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        open(dest, "wb").write(t.extractfile(m).read())
            dj = os.path.join(ex, "data.json")
            doc = json.load(open(dj))
            doc["agents"]["agent_a"]["limits"]["transfer"] = 999999
            json.dump(doc, open(dj, "w"))
            with tarfile.open(bad_b, "w:gz") as t:
                for root_dir, _, files in os.walk(ex):
                    for fn in files:
                        full = os.path.join(root_dir, fn)
                        t.add(full, arcname=os.path.relpath(full, ex))
            conf["opa_signed_bundles"] = dict(
                build_ok=r_build.returncode == 0,
                good_verified=opa_verify(good),
                tampered_refused=not opa_verify(bad_b),
                tampered_loads_without_verification=opa_value(bad_b) == 999999)
            assert conf["opa_signed_bundles"]["good_verified"] and conf["opa_signed_bundles"]["tampered_refused"], conf

    RESULTS["B_conformance"] = conf
    print(json.dumps(conf, indent=1))
    save_table(pd.DataFrame([dict(test=k, **v) for k, v in conf.items()]), "B_conformance", "Conformance tests of the prototype.")
    return conf
