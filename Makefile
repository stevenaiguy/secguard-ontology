.PHONY: validate test check-env

PYTHON ?= python3

validate:
	$(PYTHON) scripts/validate.py --mode schema-and-policy

test: validate
	$(PYTHON) scripts/validate.py --mode fixtures