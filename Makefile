PY ?= python

.PHONY: setup test lint eval demo-baseline demo-blocked demo-rugpull demo-shadow demo-mitm demo-splitview

setup:
	$(PY) -m pip install -e ".[dev]"

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check src tests servers demo
	$(PY) -m mypy src

# Demos are TBD until the gateway exists. Each target will run one script in demo/.
demo-baseline:
	$(PY) demo/01_baseline.py
demo-blocked:
	$(PY) demo/02_blocked.py
demo-rugpull:
	$(PY) demo/03_rugpull.py
demo-shadow:
	$(PY) demo/04_shadowing.py
demo-mitm:
	$(PY) demo/05_mitm.py
demo-splitview:
	$(PY) demo/06_splitview.py

eval:
	$(PY) eval/run_detection.py
	$(PY) eval/bench_latency.py
