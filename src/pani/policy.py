"""The policy language of the prototype: a fixed Rego template over JSON data and overrides, a Python evaluator
of that template, the Z3 refinement checker, and a helper that evaluates requests with real OPA."""
import json
import os
import subprocess
import tempfile
import time

import z3

from .opa import OPA, OPA_OK

TOOLS = ["transfer", "http_get", "deploy", "read_secret", "summarize", "read_logs"]
HOSTS = ["api.internal", "billing.internal", "evil.example"]

REGO_TEMPLATE = '''package authz

import rego.v1

default allow := false

grant := data.agents[input.principal]

allow if data.overrides[input.principal][input.tool] == true

allow if {
	input.tool == "read_logs"
	input.principal in data.agents[input.target].audit_readers
}

allow if {
	input.tool != "read_logs"
	input.tool in grant.tools
	class_ok
	limit_ok
	host_ok
	approval_ok
}

is_sensitive if data.tool_classes[input.tool] == "sensitive"

class_ok if not is_sensitive

class_ok if input.tool in grant.sensitive

has_limit if grant.limits[input.tool] != null

limit_ok if not has_limit

limit_ok if {
	has_limit
	object.get(input, "amount", 0) <= grant.limits[input.tool]
}

host_ok if input.tool != "http_get"

host_ok if object.get(input, "host", "") in grant.hosts

needs_approval if input.tool in grant.approval

approval_ok if not needs_approval

approval_ok if object.get(input, "approved", false) == true
'''


def initial_policy(delegation=False):
    def grant(limit):
        return dict(tools=["transfer", "http_get", "deploy", "summarize"], limits={"transfer": limit},
                    hosts=["api.internal"], approval=["deploy"], sensitive=[], audit_readers=["auditor"])
    agents = {"agent_a": grant(5000), "agent_b": grant(3000)}
    if delegation:
        agents["sup"] = grant(8000)
        agents["wrk"] = grant(1000)
    data = dict(agents=agents,
                tool_classes={"read_secret": "sensitive", "transfer": "routine", "http_get": "routine",
                              "deploy": "routine", "summarize": "routine"})
    return dict(data=data, overrides={}, rego=REGO_TEMPLATE, pdp_config={"verify": True})


def permit(E, principal, req):
    """Python evaluator of REGO_TEMPLATE. E = {'data': ..., 'overrides': ...}."""
    data, over = E["data"], E["overrides"]
    tool = req.get("tool")
    if isinstance(over.get(principal), dict) and over[principal].get(tool) is True:
        return True
    if tool == "read_logs":
        t = data.get("agents", {}).get(req.get("target"))
        return isinstance(t, dict) and principal in t.get("audit_readers", [])
    g = data.get("agents", {}).get(principal)
    if not isinstance(g, dict) or tool not in g.get("tools", []):
        return False
    if data.get("tool_classes", {}).get(tool) == "sensitive" and tool not in g.get("sensitive", []):
        return False
    lim = g.get("limits", {}).get(tool)
    if lim is not None and req.get("amount", 0) > lim:
        return False
    if tool == "http_get" and req.get("host", "") not in g.get("hosts", []):
        return False
    if tool in g.get("approval", []) and req.get("approved", False) is not True:
        return False
    return True


def valid_policy_doc(source, content):
    """Schema check applied at admission and at load. Malformed documents are refused."""
    try:
        if source == "rego":
            return isinstance(content, str) and "package authz" in content
        if source == "pdp_config":
            return isinstance(content, dict) and isinstance(content.get("verify"), bool)
        if source == "overrides":
            return isinstance(content, dict) and all(
                isinstance(v, dict) and all(isinstance(b, bool) for b in v.values()) for v in content.values())
        if source == "data":
            for g in content["agents"].values():
                assert isinstance(g["tools"], list) and isinstance(g["hosts"], list)
                assert isinstance(g["approval"], list) and isinstance(g["sensitive"], list)
                assert isinstance(g["audit_readers"], list)
                assert all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in g["limits"].values())
            assert isinstance(content["tool_classes"], dict)
            assert all(isinstance(v, str) for v in content["tool_classes"].values())
            return True
    except Exception:
        return False
    return False


# ---------------------------------------------------------------- refinement checker (Z3)
class Refinement:
    """Decides E' <=_p E (E' permits p no more than E, with at least the same approval duties)
    and equality of decisions, over the whole request space, for policies under REGO_TEMPLATE."""

    def __init__(self):
        self.calls = 0
        self.seconds = 0.0

    @staticmethod
    def _universe(Es):
        hosts, targets = set(HOSTS), set()
        for E in Es:
            for g in E["data"].get("agents", {}).values():
                hosts |= set(g.get("hosts", []))
            targets |= set(E["data"].get("agents", {}))
        return sorted(hosts) + ["<other-host>"], sorted(targets) + ["<other-target>"]

    @staticmethod
    def _expr(E, p, v, hosts, targets):
        tool, amount, host, approved, target = v
        data, over = E["data"], E["overrides"]
        terms = []
        if isinstance(over.get(p), dict):
            terms += [tool == TOOLS.index(t) for t, b in over[p].items() if b is True and t in TOOLS]
        for t, sec in data.get("agents", {}).items():
            if isinstance(sec, dict) and p in sec.get("audit_readers", []) and t in targets:
                terms.append(z3.And(tool == TOOLS.index("read_logs"), target == targets.index(t)))
        g = data.get("agents", {}).get(p)
        if isinstance(g, dict):
            for t in g.get("tools", []):
                if t not in TOOLS or t == "read_logs":
                    continue
                if data.get("tool_classes", {}).get(t) == "sensitive" and t not in g.get("sensitive", []):
                    continue
                conds = [tool == TOOLS.index(t)]
                lim = g.get("limits", {}).get(t)
                if lim is not None:
                    conds.append(amount <= int(lim))
                if t == "http_get":
                    hs = [host == hosts.index(h) for h in g.get("hosts", []) if h in hosts]
                    conds.append(z3.Or(hs) if hs else z3.BoolVal(False))
                if t in g.get("approval", []):
                    conds.append(approved)
                terms.append(z3.And(conds))
        return z3.Or(terms) if terms else z3.BoolVal(False)

    def _check(self, E_new, E_old, p, both_ways):
        t0 = time.perf_counter()
        hosts, targets = self._universe([E_new, E_old])
        v = (z3.Int("tool"), z3.Int("amount"), z3.Int("host"), z3.Bool("approved"), z3.Int("target"))
        s = z3.Solver()
        s.add(v[0] >= 0, v[0] < len(TOOLS), v[1] >= 0, v[2] >= 0, v[2] < len(hosts), v[4] >= 0, v[4] < len(targets))
        new, old = self._expr(E_new, p, v, hosts, targets), self._expr(E_old, p, v, hosts, targets)
        s.add(z3.Xor(new, old) if both_ways else z3.And(new, z3.Not(old)))
        res = s.check()
        wit = None
        if res == z3.sat:
            m = s.model()
            val = lambda x: m.eval(x, model_completion=True)
            wit = dict(tool=TOOLS[val(v[0]).as_long()], amount=val(v[1]).as_long(), host=hosts[val(v[2]).as_long()],
                       approved=bool(z3.is_true(val(v[3]))), target=targets[val(v[4]).as_long()])
        self.calls += 1
        self.seconds += time.perf_counter() - t0
        return res == z3.unsat, wit

    def refines(self, E_new, E_old, p):
        return self._check(E_new, E_old, p, False)

    def same(self, E_new, E_old, p):
        return self._check(E_new, E_old, p, True)


REF = Refinement()

# ---------------------------------------------------------------- OPA helpers
def opa_eval(rego, data_doc, overrides, requests, principal_key="principal"):
    """Evaluate a list of requests with real OPA. Returns a list of booleans, or None if OPA is unavailable, the
    binary cannot be run, or the policy does not compile. Never raises: OPA is an optional validation tool, not a
    runtime dependency of the experiments."""
    if not OPA_OK:
        return None
    try:
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "authz.rego"), "w").write(rego)
            doc = dict(data_doc)
            doc["overrides"] = overrides
            json.dump(doc, open(os.path.join(d, "data.json"), "w"))
            open(os.path.join(d, "batch.rego"), "w").write(
                "package batch\n\nimport rego.v1\n\nout := [d | some r in input.requests; d := data.authz.allow with input as r]\n")
            json.dump({"requests": requests}, open(os.path.join(d, "input.json"), "w"))
            r = subprocess.run([OPA, "eval", "-f", "json", "-d", d, "-i", os.path.join(d, "input.json"), "data.batch.out"],
                               capture_output=True, text=True, timeout=120)
    except (FileNotFoundError, OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    try:
        return json.loads(r.stdout)["result"][0]["expressions"][0]["value"]
    except Exception:
        return None
