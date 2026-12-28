PYTHON ?= python3

.PHONY: check test-hipot test-guard evaluate benchmark moa probe browser serve-moa

check: test-hipot probe moa

test-guard: test-hipot

test-hipot:
	"$(PYTHON)" -I -B -m unittest discover -s hipot/tests

evaluate:
	"$(PYTHON)" -I -B hipot/scripts/review.py --evaluate

benchmark:
	"$(PYTHON)" -I -B hipot/scripts/review.py --benchmark

moa:
	"$(PYTHON)" -I -B moa/run.py check

probe:
	"$(PYTHON)" -I -B moa/probe_build.py

browser:
	"$(PYTHON)" -I -B moa/run.py check --browser
	"$(PYTHON)" -I -B moa/probe_browser.py

serve-moa:
	"$(PYTHON)" -I -B moa/run.py serve
