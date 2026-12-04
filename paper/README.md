# Figures of the paper

| Figure | File | Source |
|---|---|---|
| Fig. 1, the suppression witness of Proposition 1 | `figures/fig_supp` | `tikz/supp.tex` |
| Fig. 2, architecture | `figures/fig_arch` | `tikz/arch.tex` |
| Fig. 3, attack matrix and ablation | `figures/fig_matrix` | `scripts/make_paper_figures.py` |
| Fig. 4, adaptive fuzzer | `figures/fig_fuzzer` | `scripts/make_paper_figures.py` |
| Fig. 5, language-model agents | `figures/fig_llm` | `scripts/make_paper_figures.py` |
| Fig. 6, language-model results by model | `figures/fig_permodel` | `scripts/make_paper_figures.py` (`fig_permodel`) and the cached LLM episodes |
| Fig. 7, security against approval burden | `figures/fig_burden` | `scripts/make_paper_figures.py` |
| Fig. 8, latency of the authorship check | `figures/fig_latency` | `scripts/make_paper_figures.py` |
| Table IV, prompt-injection results by defence | `results/run_of_record/tables/G3_injection_defence.csv` | `pani.experiments.llm_agents` |
| Fig. S1, fuzzer ablation | `figures/figS_fuzz_ablation` | `scripts/make_paper_figures.py` |
| Fig. S2, results per model | `figures/figS_permodel`, `figures/S_permodel.csv` | `scripts/make_paper_figures.py` |

Each figure is stored as PNG (600 dpi) and as vector PDF.

Data figures: `python scripts/make_paper_figures.py` redraws them from `results/run_of_record`.

TikZ figures: `pdflatex arch.tex` and `pdflatex supp.tex` in `tikz/` (standalone class, TikZ, helvet).

The manuscript itself is not part of this repository while it is under review.
