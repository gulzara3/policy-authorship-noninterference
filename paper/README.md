# Figures of the paper

| Figure | File | Source |
|---|---|---|
| Fig. 1, the suppression witness of Proposition 1 | `figures/fig_supp` | `tikz/supp.tex` |
| Fig. 2, architecture | `figures/fig_arch` | `tikz/arch.tex` |
| Fig. 3, attack matrix and ablation | `figures/fig_matrix` | `scripts/make_paper_figures.py` |
| Fig. 4, adaptive fuzzer | `figures/fig_fuzzer` | `scripts/make_paper_figures.py` |
| Fig. 5, language-model agents | `figures/fig_llm` | `scripts/make_paper_figures.py` |
| Fig. 6, results per model | `figures/fig_permodel.png`, counts in `figures/S_permodel.csv` | stored as an image; counts written by `scripts/make_paper_figures.py` |
| Fig. 7, security against approval burden | `figures/fig_burden` | `scripts/make_paper_figures.py` |
| Fig. 8, latency of the authorship check | `figures/fig_latency` | `scripts/make_paper_figures.py` |
| Table IV, outcome of eight kinds of legitimate update | `results/run_of_record/tables/E_legitimate_updates.csv` | `pani.experiments.legitimate_updates` |
| Fig. S1, fuzzer ablation | `figures/figS_fuzz_ablation` | `scripts/make_paper_figures.py` |
| Fig. S2, per-model results (bar chart) | `figures/figS_permodel`, `figures/S_permodel.csv` | `scripts/make_paper_figures.py` (`fig_permodel`) |

Script-generated figures are stored as PNG (600 dpi) and vector PDF. Fig. 6 is provided as a PNG image.

Data figures: `python scripts/make_paper_figures.py` redraws them from `results/run_of_record`.

TikZ figures: `pdflatex arch.tex` and `pdflatex supp.tex` in `tikz/` (standalone class, TikZ, helvet).

The manuscript itself is not part of this repository while it is under review.
