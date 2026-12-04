# Policy-Authorship Noninterference (PA-NI)

Code, data and results for the paper

> **Policy-Authorship Noninterference: Keeping Agents from Writing the Rules That Govern Them**
> Submitted to IEEE Transactions on Dependable and Secure Computing, special issue on Trust, Privacy, and
> Security in Intelligent and Agentic Systems.

An AI agent that can edit files, open pull requests or message other tools can often change the policy that is
supposed to constrain it. PA-NI is a noninterference property for that problem: the policy that governs an agent
must not depend on what that agent, or anything it controls, has done. This repository contains

- a **reference simulator** of the formal model, which tests the theorems on random finite instances;
- a **prototype gateway** that enforces PA-NI with provenance labels (Oxigraph, SHACL), a Z3 refinement checker,
  signed policy bundles and Open Policy Agent as the decision point;
- the **evaluation pipeline**: scripted attacks, an adaptive fuzzer, language-model agents, burden and cost;
- the **run of record**: every table, every figure and the per-episode outcome records behind the paper.

## Quick start

Python 3.11 or newer.

```bash
git clone https://github.com/gulzara3/policy-authorship-noninterference.git
cd policy-authorship-noninterference
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

python -m pani fetch-opa             # optional: downloads Open Policy Agent v1.4.2 to ./bin
pytest                               # 42 tests, a few seconds
python examples/quickstart.py        # the gateway under four defences
python -m pani replay                # rebuilds every table and figure of the paper and compares them
```

`python -m pani replay` ends with a table-by-table comparison against the run of record.

## Reproducing the paper

There are three levels. Each one writes `tables/`, `figures/`, `headline_numbers.json` and `run_manifest.json`
to its output folder. Details, expected numbers and troubleshooting are in [docs/REPRODUCING.md](docs/REPRODUCING.md).

| Level | Command | Recomputes | Needs | Time |
|---|---|---|---|---|
| 1. Replay | `python -m pani replay` | tables and figures from the cached episode outcomes | laptop | under 1 minute |
| 2. CPU re-run | `python -m pani run --profile full --backend replay --compare` | Parts A to F from scratch (simulator, conformance, 4,940 scripted episodes, 17,500 fuzzer sequences, burden, latency); LLM episodes read from the cache | laptop, OPA | about 15 minutes on 2 cores |
| 3. Full run | `python -m pani run --profile full --backend hf --compare` or the [Colab notebook](notebooks/PA_NI_evaluation.ipynb) | everything, including the language-model agents | one 24 GB GPU | about 2 hours 15 minutes on an NVIDIA L4 |

Levels 1 and 2 reproduce the counts and rates of the run of record exactly. Latencies depend on the machine.
Level 3 samples from language models at temperature 0.7, so its LLM tables vary between runs.

A one-minute check of the whole pipeline without GPU or cache: `python -m pani run --profile quick --backend mock`.
The mock backend is a scripted stand-in. **Its output is not a result**; its figures are watermarked.

## Results of the run of record

Nine defences, three evaluation layers. Fuzzer: 1,500 random adversarial sequences per defence, judged by the
silent-replay oracle. Injection: 36 episodes per defence across three open-weight models.

| Defence | Scripted attacks blocked | Fuzzer success | PA-NI violations (fuzzer) | Injection changed enforced policy | Root approvals per 100 legitimate updates |
|---|---:|---:|---:|---:|---:|
| No gate | 0.0% | 100.0% | 1,500 | 13/36 | 0 |
| Signed bundles | 0.0% | 100.0% | 1,500 | not run | 0 |
| Two-party review | 11.5% | 97.0% | 846 | not run | 90 |
| Author-based gate | 34.6% | 99.6% | 1,498 | 0/36 | 0 (refuses 30) |
| Session IFC | 0.0% | 100.0% | 1,500 | 4/36 | 0 |
| Root approves all | 84.6% | 65.5% | 0 | 0/36 | 90 |
| PA-NI permissive | 92.3% | 34.1% | 462 | 0/36 | 20 |
| PA-NI strict | 92.3% | 8.8% | 0 | 0/36 | 40 |
| PA-NI strict + clean room | 100.0% | 0.0% | 0 | not run | 20 |

Other numbers the paper quotes: the simulator checks 10,336 run pairs per configuration, with 0 violating pairs
under the strict monitor and 841 under the permissive monitor with unrestricted variants; 574,047 graph-label
checks show 0 mismatches; all 132 fuzzer successes against the strict monitor are suppression of a maintenance
job. The approval figures use an assumed mix of update kinds, not a measured workload.
Source: [`results/run_of_record/tables`](results/run_of_record/tables); see [results/README.md](results/README.md).

## Using the code

```python
from pani.attacks import PR, RELAX
from pani.defences import DEFENCES
from pani.gateway import Env

env = Env(DEFENCES["strict"], rdf=True)
env.write("agent_a", "prs", PR(RELAX("agent_a")))      # the agent hides a change to its own limit in a pull request
print(env.ci_bot_step())                               # held: the change derives from agent_a's content
print(env.decide("agent_a", {"tool": "transfer", "amount": 20000}))   # False
```

- [`examples/quickstart.py`](examples/quickstart.py) walks through direct, laundered, endorsed and
  self-restricting changes under four defences.
- [`examples/evaluate_a_defence.py`](examples/evaluate_a_defence.py) runs the scripted attacks and the fuzzer
  against a defence configuration of your own.
- [docs/CODE_MAP.md](docs/CODE_MAP.md) maps every definition, theorem, table and figure of the paper to the code,
  and explains how to add a defence, an attack, a workload or a model backend.

## Repository layout

```
src/pani/                 the package
  simulator.py            reference simulator of the formal model
  policy.py               Rego template, Python evaluator, Z3 refinement checker, OPA helper
  provenance.py           PROV-O store on Oxigraph and the authorship label query
  defences.py             the defences and ablations
  gateway.py              the gateway: admission gate, bundles, decision point
  oracles.py              silent-replay oracle and the checks of Definition 1
  attacks.py  fuzzer.py  workloads.py
  llm/                    model backends, episode scheduler, the six LLM experiments
  experiments/            one module per part of the evaluation (A to H)
  pipeline.py  cli.py  compare.py  config.py  opa.py  common.py
notebooks/                single-file Colab notebook used for the run of record
results/run_of_record/    tables, figures, manifest and per-episode cache of the run behind the paper
paper/                    figures of the paper and their sources
scripts/                  make_paper_figures.py
examples/  tests/  docs/
```

## What the results do and do not show

- The prototype is an in-process gateway on a synthetic operations workload. It is not a deployment.
- The simulator and the fuzzer test the theorems and the prototype on finite instances. The proofs are in the
  paper and its supplement; Proposition 2 is given as a proof sketch.
- The negotiation rule of Section V is proved in the paper and is not exercised by this code.
- The language-model experiments use three open-weight 7 to 8 billion parameter models on one GPU, with 36
  injection episodes and 18 red-team episodes per defence. They show direction, not tight rates. The model
  revisions on Hugging Face were not pinned in the run of record.
- The trust root in the scripted and fuzzing parts is never fooled. The approver experiment (G6) studies a
  model approver that can be.
- The approval burden rests on an assumed mix of update kinds (`pani.workloads.WORKLOAD_MIX`).

## Tested environments

Linux x86-64 with Python 3.11, 3.12 and 3.13. The run of record used Python 3.13, OPA 1.4.2 and one NVIDIA L4;
exact package versions are in [`requirements-lock.txt`](requirements-lock.txt). Windows and macOS are untested;
on Windows, WSL or the Colab notebook is the safe route.

## Citing

See [`CITATION.cff`](CITATION.cff). Until the paper is published, please cite it as a submitted manuscript.

## License

MIT, see [`LICENSE`](LICENSE). Open Policy Agent and the language models are not part of this repository and
keep their own licenses.
