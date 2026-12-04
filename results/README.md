# Results

`run_of_record/` is the run behind the paper: profile `full`, seed 20261130, finished 1 December 2026.

| File | Content |
|---|---|
| `run_manifest.json` | environment, package versions, OPA version, GPU, profile sizes, hash of every table and figure |
| `headline_numbers.json` | the numbers the paper quotes, as collected by the pipeline |
| `tables/*.csv`, `tables/*.tex` | the 16 result tables |
| `figures/` | working figures written by the pipeline; the figures of the paper are in `paper/figures` |
| `cache/*.jsonl` | one outcome record per episode; see `docs/CODE_MAP.md` for the format |

## Tables

| Table | Part | Used for |
|---|---|---|
| `A_model_validation` | A | Table II |
| `B_conformance` | B | Section VII-A |
| `C_blocked_by_attack_and_defence`, `C_ablation` | C | Fig. 3, Table III |
| `D_fuzzer` | D | Fig. 4, Table III, Fig. S1 |
| `E_legitimate_updates`, `E_burden_vs_security` | E | Fig. 6, Table III |
| `F_latency_vs_ancestry`, `F_proposal_latency` | F | Fig. 7, Section VII-G |
| `G1_prevalence`, `G3_injection_defence`, `G4_adaptive`, `G6_approver` | G | Fig. 5 |
| `G2_utility`, `G5_suppression` | G | Section VII-E and the supplement |
| `H_headline` | H | overview across the three evaluation layers |

## Notes on this copy

- The manifest reports a wall clock of 4.8 minutes because that session resumed from the cache of earlier
  sessions. The first full session took about 2 hours 15 minutes on one NVIDIA L4.
- The manifest lists the profile key `nego_n`. It is unused: the code contains no negotiation experiment.
- Cache file names replace `/` and `|` by `_`, so that they are valid on every operating system.
- The cache holds outcome records, not model transcripts. The transcripts were not stored.
- Model revisions on Hugging Face were not pinned. The model identifiers are in the manifest.
