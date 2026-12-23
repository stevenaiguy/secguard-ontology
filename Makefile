.PHONY: validate test redteam check-env

PYTHON ?= python3

validate:
	$(PYTHON) scripts/validate.py --mode schema-and-policy

test: validate
	$(PYTHON) scripts/validate.py --mode fixtures

redteam:
	$(PYTHON) benchmarks/redteam-2026/runner.py
