# Convenience targets. On Windows use the python commands shown in README.md instead.
.PHONY: install test smoke replay cpu full figures lint

install:
	pip install -e ".[dev]"

test:
	pytest

lint:
	ruff check src tests scripts examples

smoke:            ## 1 minute: the whole pipeline on the quick profile with the mock backend (NOT a result)
	python -m pani run --profile quick --backend mock

replay:           ## rebuild every table and figure from the cached episodes of the run of record, then compare
	python -m pani replay

cpu:              ## recompute Parts A to F from scratch, read LLM episodes from the cache, then compare
	python -m pani run --profile full --backend replay --out runs/full_cpu --compare

full:             ## everything from scratch; needs a 24 GB GPU
	python -m pani run --profile full --backend hf --out runs/full_gpu --compare

figures:          ## the figures of the paper, drawn from the run of record
	python scripts/make_paper_figures.py
