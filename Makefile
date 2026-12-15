.PHONY: lint types test check corpus lab bench numbers verify

lint:
	ruff check .
	ruff format --check .

types:
	mypy src

test:
	pytest

check: lint types test

corpus:
	python3 scripts/verify_corpus.py

lab:
	python3 scripts/verify_lab.py

bench: corpus lab

numbers:
	python3 scripts/check_readme.py

verify: check bench numbers
