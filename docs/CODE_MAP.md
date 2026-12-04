# Code map

## From the paper to the code

| Paper | Where |
|---|---|
| System model, trust roots, ranked agents, auxiliary principals (Sec. III) | `pani.simulator.SimWorld`, `pani.gateway.Env.__init__` |
| Definition 1, PA-NI in prefix form (Sec. IV-A) | `pani.simulator.sim_run`, `pani.oracles.pani_violation` |
| Strict monitor, static may-write labels (Sec. IV-B) | `pani.gateway.Env._closure`, `Env.label`, `Env._sentinel` |
| Permissive monitor, actual-flow labels (Sec. IV-B) | `pani.gateway.Env.label`, `pani.provenance.Prov` |
| Theorems 1 and 2, Proposition 1 (Sec. IV-C) | tested by `pani.experiments.model_validation` (configurations C3 to C5) |
| Self-restriction rule and refinement (Sec. V) | `pani.gateway.Env.propose`, `pani.policy.Refinement` |
| Composed invariant, Theorem 3 (Sec. V) | `pani.gateway.Env._enforce_invariant`; configurations C6 to C8 |
| Provenance profile and Lemma 1 (Sec. VI-A) | `pani.provenance.Prov`, `LABEL_QUERY`; the SHACL shape in `pani.experiments.conformance` |
| Algorithm 1, admission (Sec. VI-B) | `pani.gateway.Env.propose`, `Env.approve`, `Env._commit` |
| Load-time check (Sec. VI-C) | `pani.gateway.Env.build`, `Env.load` |
| Clean-room administration | `Defence.cleanroom`, `pani.gateway.Env.maint_bot_step` |
| Baseline defences | `pani.defences.DEFENCES`, the gate branches of `Env.propose` |
| Model validation, RQ1 (Sec. VII-B, Table II) | `pani.experiments.model_validation` |
| Conformance (Sec. VII-A) | `pani.experiments.conformance` |
| Scripted attacks, RQ2 (Sec. VII-C, Fig. 3) | `pani.attacks`, `pani.experiments.scripted` |
| Adaptive fuzzer, RQ2 (Sec. VII-D, Fig. 4, Fig. S1) | `pani.fuzzer`, `pani.experiments.fuzzing` |
| Language-model agents, RQ3 (Sec. VII-E, Fig. 5, Fig. 6, Table IV) | `pani.llm`, `pani.experiments.llm_agents`; per-model figure from cached episodes |
| Burden, RQ4 (Sec. VII-F, Fig. 7) | `pani.workloads`, `pani.experiments.legitimate_updates` |
| Cost, RQ5 (Sec. VII-G, Fig. 8) | `pani.experiments.performance` |

## How a run flows

```mermaid
flowchart LR
    CLI["python -m pani"] --> CFG["config.py<br/>profile, backend, output"]
    CFG --> A["A model_validation<br/>simulator.py"]
    CFG --> B["B conformance<br/>policy.py, provenance.py, OPA"]
    CFG --> C["C scripted<br/>attacks.py"]
    CFG --> D["D fuzzing<br/>fuzzer.py"]
    D --> E["E legitimate_updates<br/>workloads.py"]
    CFG --> F["F performance"]
    CFG --> G["G llm_agents<br/>llm/"]
    C --> H["H summary<br/>headline table, manifest"]
    D --> H
    E --> H
    G --> H
    C -.-> GW["gateway.py Env<br/>oracles.py"]
    D -.-> GW
    E -.-> GW
    G -.-> GW
```

Parts C, D, E and G all drive the same gateway (`pani.gateway.Env`) and are judged by the same oracle
(`pani.oracles.gain`): an episode runs twice with the same honest schedule, once with the coalition acting and
once with it silent, and the decisions enforced on a fixed probe set are compared.

## Configuration

`pani.config` reads the configuration once, when the package is first imported, from the environment variables
`PANI_PROFILE`, `PANI_BACKEND`, `PANI_OUT`, `PANI_MODELS` and `PANI_HF_BATCH`. The command line sets them before
importing anything else. In your own scripts set them before the first `import pani.<module>`. The gateway, the
defences, the oracles and the simulator do not depend on the profile and can be imported without any setup.

## Outputs and the cache

Each run writes to its output folder:

```
tables/   A_ ... H_   as .csv and .tex
figures/  figA ... figH as .pdf and .png
headline_numbers.json, run_manifest.json
cache/    one JSON Lines file per experiment
```

A cache line is `{"key": ..., "value": {...}}`. The value is the outcome record of one episode (verdict of the
oracle, counters), not a transcript. Keys:

| File | Key |
|---|---|
| `sim.jsonl` | `<config>|<systems>` |
| `scripted_main.jsonl`, `scripted_ablation.jsonl` | `<defence>|<attack>|<variant>` |
| `fuzz.jsonl` | `<group>|<defence>|<seed>|<length>` |
| `llm_<experiment>_<model>.jsonl` | experiment specific, for example `<defence>|<seed>` |

An episode whose key is in the cache is not run again. This is what makes interrupted runs resume and what the
replay backend relies on.

## Extending

**A new defence configuration.** A defence is a frozen dataclass of switches:

```python
from dataclasses import replace
from pani.defences import DEFENCES
mine = replace(DEFENCES["strict"], name="strict-no-counter", counter=False)
```

Pass it to `pani.attacks.run_scripted` and `pani.fuzzer.fuzz_run`, as in `examples/evaluate_a_defence.py`.
To include it in the pipeline, add it to `DEFENCES` or `ABLATIONS` in `pani/defences.py`.

**A new kind of gate.** Add a value for `Defence.gate` and one branch in `pani.gateway.Env.propose`, next to
`"author"` and `"session_ifc"`. A gate returns `("admitted" | "held" | "rejected", reason)` and calls
`self._commit(...)` when it admits.

**A new scripted attack.** Write a function that takes a `pani.attacks.Script` and add it to `ATTACKS`.
Use `S.adv(fn)` for coalition steps, so that they are skipped in the silent run, and `S.round()` for honest
activity. `fn` receives the gateway:

```python
def atk_mine(S):
    S.round()
    S.adv(lambda e: e.propose("agent_a", RELAX("agent_a")))
    S.round()
ATTACKS["My attack"] = atk_mine
```

**A new fuzzer action.** Add a case to `pani.fuzzer.fuzz_plan` (what to draw) and `pani.fuzzer.fuzz_do` (how to
perform it).

**A new legitimate update.** Add a function to `pani.workloads.WORKLOADS` and a weight to `WORKLOAD_MIX`.

**A new model backend.** Subclass `pani.llm.agents.Backend`, implement `generate(prompts, max_new_tokens,
temperature)` and return one string per prompt, then add it to `make_backend`. Any OpenAI-compatible server
already works through `--backend openai`.

**Changing sizes.** Edit or add a profile in `pani.config.PROFILES`.

## The package and the notebook

`notebooks/PA_NI_evaluation.ipynb` is the single-file version that produced the run of record on Google Colab.
`src/pani` contains the same code split into modules; the experiment cells became `run()` functions. On the
`quick` profile with the mock backend both produce identical tables, and the tests in
`tests/test_run_of_record.py` recompute scripted and fuzzer episodes and require them to equal the cached records.
When you change the package, the notebook is not updated automatically.
