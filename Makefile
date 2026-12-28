PYTHON ?= python3

.PHONY: check test-guard evaluate benchmark moa probe browser serve-moa

check: test-guard probe moa

test-guard:
	"$(PYTHON)" -I -B -m unittest discover -s guard/tests

evaluate:
	"$(PYTHON)" -I -B guard/scripts/review.py --evaluate

benchmark:
	"$(PYTHON)" -I -B guard/scripts/review.py --benchmark

moa:
	"$(PYTHON)" -I -B moa/run.py check

probe:
	"$(PYTHON)" -I -B moa/probe_build.py

browser:
	"$(PYTHON)" -I -B moa/run.py check --browser
	"$(PYTHON)" -I -B moa/probe_browser.py

serve-moa:
	"$(PYTHON)" -I -B moa/run.py serve
