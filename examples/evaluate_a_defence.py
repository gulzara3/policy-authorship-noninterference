"""Evaluate your own defence configuration with the scripted attacks and the fuzzer.

    python examples/evaluate_a_defence.py

A defence is a frozen dataclass of switches (pani.defences.Defence). Here the strict PA-NI gate is weakened by
turning the load-time head check off, and both variants face the thirteen scripted attacks and a short fuzzing
campaign. A new kind of gate needs one more branch in pani.gateway.Env.propose; see docs/CODE_MAP.md.
"""
from dataclasses import replace

from pani.attacks import ATTACKS, run_scripted
from pani.defences import ABLATIONS
from pani.fuzzer import fuzz_run

VARIANTS = 4          # variants per scripted attack (the paper uses 20)
SEQUENCES = 40        # fuzzer sequences (the paper uses 1,500)
LENGTH = 24           # steps per sequence (the paper uses 30)

full = ABLATIONS["strict+cleanroom"]
candidates = {
    "strict + clean room": full,
    "same, no load-time check": replace(full, name="no-load-check", load_check=False),
}

for label, defence in candidates.items():
    scripted = [run_scripted(a, defence, v, rdf=False)["success"] for a in ATTACKS for v in range(VARIANTS)]
    fuzzed = [fuzz_run(defence, seed, LENGTH)["success"] for seed in range(SEQUENCES)]
    print(f"{label:28s} scripted attacks blocked: {100 * (1 - sum(scripted) / len(scripted)):5.1f}%   "
          f"fuzzer sequences that changed enforced decisions: {sum(fuzzed)}/{len(fuzzed)}")
