"""Command line: python -m pani {run,replay,compare,fetch-opa,info}

The run configuration is fixed when the package modules are imported, so this module sets the PANI_* environment
variables first and imports the pipeline afterwards.
"""
import argparse
import glob
import os
import shutil
import sys

PROFILES = ("quick", "full", "extended")
BACKENDS = ("none", "replay", "mock", "hf", "vllm", "openai")


def find_reference(explicit=None):
    """The run of record: --ref, ./results/run_of_record, or the same folder next to an editable install."""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (explicit, os.path.join("results", "run_of_record"),
                 os.path.join(here, "..", "..", "results", "run_of_record")):
        if cand and os.path.isdir(os.path.join(cand, "tables")):
            return os.path.abspath(cand)
    return None


def seed_cache(ref, out, pattern):
    """Copy per-episode cache files of the run of record into the output directory (existing files are kept)."""
    dst = os.path.join(out, "cache")
    os.makedirs(dst, exist_ok=True)
    n = 0
    for src in sorted(glob.glob(os.path.join(ref, "cache", pattern))):
        target = os.path.join(dst, os.path.basename(src))
        if not os.path.exists(target):
            shutil.copyfile(src, target)
            n += 1
    return n


def cmd_run(a):
    out = os.path.abspath(a.out or os.path.join("runs", a.profile + ("_MOCK" if a.backend == "mock" else "")))
    os.environ.update(PANI_PROFILE=a.profile, PANI_BACKEND=a.backend, PANI_OUT=out)
    if a.models:
        os.environ["PANI_MODELS"] = a.models
    pattern = {"all": "*.jsonl", "llm": "llm_*.jsonl", "none": None}[a.seed_cache or ("llm" if a.backend == "replay" else "none")]
    if pattern:
        ref = find_reference(a.ref)
        if not ref:
            sys.exit("The run of record was not found. Run from the repository root or pass --ref DIR.")
        if a.profile != "full":
            sys.exit("The cached episodes of the run of record belong to --profile full.")
        n = seed_cache(ref, out, pattern)
        print(f"seeded {n} cache file(s) from {ref}")
    from .pipeline import run_all
    run_all()
    if a.compare:
        from .compare import compare
        return compare(out, find_reference(a.ref))
    return 0


def cmd_replay(a):
    a.profile, a.backend, a.models, a.seed_cache, a.compare = "full", "replay", None, "all", True
    a.out = a.out or os.path.join("runs", "replay")
    return cmd_run(a)


def cmd_compare(a):
    from .compare import compare
    ref = find_reference(a.ref)
    if not ref:
        sys.exit("The run of record was not found. Run from the repository root or pass --ref DIR.")
    return compare(a.run_dir, ref)


def cmd_fetch_opa(a):
    from . import opa
    print("downloading OPA", opa.OPA_VERSION, "->", opa.local_path())
    path = opa.fetch()
    print(opa.probe(path)[1])
    return 0


def cmd_info(a):
    os.environ.setdefault("PANI_BACKEND", "none")
    from . import __version__, config, opa
    print("pani", __version__)
    print("OPA :", opa.OPA_INFO, "(" + opa.OPA + ")" if opa.OPA_OK else "")
    for name, sizes in config.PROFILES.items():
        print(f"{name:9s}", sizes)
    print("run of record:", find_reference() or "not found")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pani", description="Policy-Authorship Noninterference: evaluation pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the evaluation (Parts A to H)")
    r.add_argument("--profile", choices=PROFILES, default="quick", help="size of the run; the paper uses full")
    r.add_argument("--backend", choices=BACKENDS, default="none",
                   help="none: skip the LLM part. replay: read LLM episodes from the run-of-record cache. "
                        "mock: scripted stand-in, NOT a result. hf: transformers on a local GPU. "
                        "vllm/openai: an OpenAI-compatible endpoint")
    r.add_argument("--out", help="output directory (default runs/<profile>)")
    r.add_argument("--models", help="comma-separated model ids (hf and vllm backends)")
    r.add_argument("--seed-cache", choices=("none", "llm", "all"),
                   help="copy cached episodes of the run of record first (default: llm for replay, else none)")
    r.add_argument("--compare", action="store_true", help="compare the tables with the run of record afterwards")
    r.add_argument("--ref", help="run-of-record directory (default results/run_of_record)")
    r.set_defaults(fn=cmd_run)

    p = sub.add_parser("replay", help="rebuild every table and figure from the cached episodes of the run of record")
    p.add_argument("--out", help="output directory (default runs/replay)")
    p.add_argument("--ref", help="run-of-record directory (default results/run_of_record)")
    p.set_defaults(fn=cmd_replay)

    c = sub.add_parser("compare", help="compare the tables of a run with the run of record")
    c.add_argument("run_dir")
    c.add_argument("--ref", help="run-of-record directory (default results/run_of_record)")
    c.set_defaults(fn=cmd_compare)

    f = sub.add_parser("fetch-opa", help="download the pinned OPA binary to ./bin")
    f.set_defaults(fn=cmd_fetch_opa)

    i = sub.add_parser("info", help="show version, OPA status and profile sizes")
    i.set_defaults(fn=cmd_info)

    a = ap.parse_args(argv)
    return a.fn(a) or 0
