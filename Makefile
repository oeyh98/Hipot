PYTHON ?= python3

.PHONY: check test-guard evaluate moa browser serve-moa

check: test-guard moa

test-guard:
	"$(PYTHON)" -I -B -m unittest discover -s guard/tests

evaluate:
	"$(PYTHON)" -I -B guard/scripts/review.py --evaluate

moa:
	"$(PYTHON)" -I -B moa/run.py check

browser:
	"$(PYTHON)" -I -B moa/run.py check --browser

serve-moa:
	"$(PYTHON)" -I -B moa/run.py serve
