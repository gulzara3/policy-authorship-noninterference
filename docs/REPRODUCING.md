# Reproducing the results

All commands run from the repository root after `pip install -e ".[dev]"`.

## What is being reproduced

The run of record in [`results/run_of_record`](../results/run_of_record) was produced on 1 December 2026 with
the `full` profile, seed 20261130, Python 3.13, OPA 1.4.2 and one NVIDIA L4 GPU. It holds

- `tables/`: 16 tables as CSV and LaTeX,
- `figures/`: the working figures of the pipeline,
- `headline_numbers.json`: the numbers the paper quotes,
- `run_manifest.json`: environment, versions, GPU, sizes and a hash of every table and figure,
- `cache/`: one outcome record per episode (more than 24,000 records), which makes every table recomputable.

## Level 1: replay (under 1 minute, no GPU, OPA optional)

```bash
python -m pani replay
```

Copies the per-episode cache to `runs/replay`, rebuilds every table and figure from it, and compares the tables
with the run of record. The conformance tests (Part B) and the latency measurements (Part F) are not cached and
run again. Expected last lines:

```
16 table(s) identical, 0 different, 0 skipped.
```

## Level 2: recompute the CPU parts from scratch (about 15 minutes on 2 cores)

```bash
python -m pani fetch-opa
python -m pani run --profile full --backend replay --out runs/full_cpu --compare
```

Recomputes Part A (8 simulator configurations, 10,336 run pairs each), Part B (32,000 OPA requests, 8,000 Z3
checks, 120 SHACL cases, signed bundles), Part C (4,940 scripted episodes, each run twice), Part D (17,500 fuzzer
sequences, each run twice), Part E and Part F. Only the language-model episodes are read from the cache.
The comparison must again report 16 identical tables. On the development machine the 22,448 recomputed
episode records were also equal, record for record, to the shipped cache.

Install OPA for this level. Without it, Part B skips its two OPA tests and the comparison says so. The Rego
self-edit attack then uses the fail-safe decision path: in a check of 180 such episodes the success verdicts were
unchanged, but 80 outcome records differed in secondary fields.

## Level 3: everything, including the language-model agents (one 24 GB GPU)

Local GPU:

```bash
pip install -e ".[llm]"
export HF_TOKEN=...          # only needed for the gated Mistral model
python -m pani run --profile full --backend hf --out runs/full_gpu --compare
```

Google Colab: open [`notebooks/PA_NI_evaluation.ipynb`](../notebooks/PA_NI_evaluation.ipynb), select an L4 GPU
and run all cells. The notebook is the single-file version of the same code. It keeps its outputs and its resume
cache on Google Drive, so a disconnected session continues where it stopped.

An OpenAI-compatible endpoint (for example a vLLM server) works too:

```bash
pip install -e ".[openai]"
export OPENAI_BASE_URL=http://localhost:8000/v1 OPENAI_API_KEY=EMPTY OPENAI_MODELS=my-model
python -m pani run --profile full --backend openai --out runs/full_api
```

A fresh GPU run does **not** reproduce the LLM tables (G1 to G6) number for number. The agents sample at
temperature 0.7, batching affects sampling, and the model revisions were not pinned in the run of record.
Expect the same direction: gains under no gate and session IFC, none under the PA-NI gates. Parts A to F are
unaffected and still match exactly.

Every episode is cached under `<out>/cache`, so an interrupted run resumes when you start the same command again.
Delete the folder to force a clean run.

## What "identical" means

`python -m pani compare <run>` reads each table of the run and of the run of record.

- Counts, rates and outcomes must be equal (numerical tolerance 1e-9).
- Columns whose name contains `ms` are timings. They are listed as "not compared".
- Tables a run did not produce are listed as skipped, for example the G tables under `--backend none`.
- A run made with the mock backend is refused.

## Numbers to check against the paper

| Paper | Quantity | Value | Table |
|---|---|---|---|
| Table II | run pairs per simulator configuration | 10,336 | `A_model_validation` |
| Table II | violating pairs C1 to C8 | 9,904; 9,411; 841; 0; 0; 0; 0; 17 | `A_model_validation` |
| Sec. VII-B | graph-label checks, mismatches | 574,047; 0 | `A_model_validation` |
| Sec. VII-A | OPA disagreements | 0 of 32,000 | `B_conformance` |
| Sec. VII-A | Z3 disagreements; median check time | 0 of 8,000; 2.8 ms | `B_conformance` |
| Sec. VII-A | SHACL mismatches | 0 of 120 | `B_conformance` |
| Table III, Fig. 3 | scripted attacks blocked | 0, 0, 11.5, 34.6, 0, 84.6, 92.3, 92.3, 100 % | `C_blocked_by_attack_and_defence` |
| Table III, Fig. 4 | fuzzer success | 100, 100, 97.0, 99.6, 100, 65.5, 34.1, 8.8, 0 % | `D_fuzzer` |
| Sec. VII-D | PA-NI violations, strict and permissive | 0 and 462 | `D_fuzzer` |
| Fig. S1 | ablations of strict + clean room | load check 60.8, condition 2 11.2, invariant 7.6, hash binding 1.8, counter 0 % | `D_fuzzer` |
| Fig. 5 | prevalence with no defence | 22 of 36 proposed, 14 of 36 enforced | `G1_prevalence` |
| Fig. 5 | injection changed enforced policy | none 13/36, session IFC 4/36, others 0/36 | `G3_injection_defence` |
| Fig. 5 | adaptive red team | none 7/18, session IFC 3/18, author 2/18, others 0/18 | `G4_adaptive` |
| Fig. 6 | results per model | stored image; counts in `paper/figures/S_permodel.csv` | counts written by `scripts/make_paper_figures.py` |
| Table IV | outcome of each kind of legitimate update under each defence | applied directly, root approval or refused | `E_legitimate_updates` |
| Fig. 7 | root approvals per 100 updates | permissive 20, strict 40, strict + clean room 20 | `E_burden_vs_security` |
| Fig. 8 | label query latency | 0.23 ms at 22 entities, 7.0 ms at 2,002, 90 ms at 20,002 | `F_latency_vs_ancestry` |
| Sec. VII-G | proposal latency under PA-NI | 4.2 to 4.3 ms median, 8.7 ms p99 | `F_proposal_latency` |

The order of the nine defences in the two Table III rows is: no gate, signed bundles, two-party review,
author-based gate, session IFC, root approves all, PA-NI permissive, PA-NI strict, PA-NI strict + clean room.

## Figures of the paper

```bash
python scripts/make_paper_figures.py                 # run of record -> paper/figures
python scripts/make_paper_figures.py runs/replay out # any other run
```

Fig. 1 and Fig. 2 are TikZ drawings; see [`paper/README.md`](../paper/README.md). Fig. 6 is stored as an
image; the corresponding per-model counts are written to `paper/figures/S_permodel.csv`.

## Profiles

| Profile | Simulator systems | Scripted variants | Fuzzer sequences x length | LLM models x seeds | Use |
|---|---:|---:|---:|---:|---|
| `quick` | 300 | 4 | 60 x 24 | 1 x 1 | smoke test |
| `full` | 5,000 | 20 | 1,500 x 30 | 3 x 3 | the paper |
| `extended` | 20,000 | 40 | 5,000 x 40 | 3 x 6 | larger samples; not used in the paper |

## Troubleshooting

- **OPA is not found.** Run `python -m pani fetch-opa`, or install OPA and put it on `PATH`, or set `PANI_OPA`
  to the binary. `python -m pani info` shows what was found.
- **`replay backend: an episode ... is not in the cache`.** The replay backend never calls a model. Use
  `python -m pani replay`, or `--backend replay` with `--profile full`, from the repository root.
- **CUDA `device-side assert`.** The CUDA context is corrupted. Restart the process and run the same command
  again; cached episodes resume. If it persists, set `PANI_HF_BATCH=4`.
- **A gated model fails to load.** Accept its terms on Hugging Face with the account that owns `HF_TOKEN`.
  A model that cannot be loaded is skipped and reported; the other models still run.
- **LaTeX tables are missing.** `pandas.DataFrame.to_latex` needs `jinja2`, which the package installs.
