PYTHON ?= python3
.PHONY: demo test verify sample local audit
demo:
	$(PYTHON) -m gate demo

test:
	$(PYTHON) -m unittest discover -s tests -v

verify: test demo

sample:
	mvn -B -ntp -f sample/pom.xml clean package

local: sample
	$(PYTHON) -m gate local

audit:
	$(PYTHON) -m gate audit --scope local

.PHONY: evidence
evidence:
	$(PYTHON) -m scripts.verify_evidence
