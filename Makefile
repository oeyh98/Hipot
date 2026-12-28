PYTHON ?= python3

.PHONY: check test-guard moa serve-moa

check: test-guard moa

test-guard:
	"$(PYTHON)" -I -B -m unittest discover -s guard/tests

moa:
	"$(PYTHON)" -I -B moa/run.py check

serve-moa:
	"$(PYTHON)" -I -B moa/run.py serve
