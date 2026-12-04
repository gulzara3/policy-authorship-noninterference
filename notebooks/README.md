# Colab notebook

`PA_NI_evaluation.ipynb` is the single-file version of the evaluation. It produced the run of record on Google
Colab with one NVIDIA L4 GPU. It installs its own dependencies and downloads OPA, so it needs nothing from this
repository.

1. Open the notebook in Google Colab and choose Runtime > Change runtime type > L4 GPU.
2. Leave `PROFILE = "full"` for the results of the paper. Set `PROFILE = "quick"` for a 15 to 20 minute check.
3. Runtime > Run all. Approve the Google Drive prompt. Outputs and the resume cache go to
   `My Drive/PA_NI_results/pani_results_<profile>/`.

If Colab disconnects, run all cells again. Finished episodes are read from the cache.

The first two models (Qwen2.5-7B-Instruct, Hermes-3-Llama-3.1-8B) need no token. Mistral-7B-Instruct-v0.3 is
gated: add `HF_TOKEN` under Colab Secrets and accept the model terms on Hugging Face once. A model that cannot be
loaded is skipped and reported.

`BACKEND = "mock"` runs the language-model part with a scripted stand-in and no GPU. Mock output is not a result;
its figures are watermarked and written to a separate folder.

Two things differ from the file that ran on 1 December 2026: the introductory text was corrected, and cache file
names now replace `|` by `_` so that they are valid on Windows. The code is otherwise unchanged. The maintained
code is the `pani` package in `src/`; see `docs/CODE_MAP.md`.
