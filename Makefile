.PHONY: help run test lint audit ui
help:  ## List targets
	@grep -E '^[a-z]+:.*##' Makefile | sed 's/:.*##/ -/'
run:  ## Start the dev server on 127.0.0.1:8000
	CYBERSHIELD_ENV=development python -m uvicorn backend.main:app --port 8000 --no-server-header
test:  ## Run all test suites
	python tools/run_all_tests.py
lint:  ## Ruff and mypy
	ruff check . && mypy backend/control_plane backend/agent backend/metrics.py
audit:  ## Dependency vulnerability scan
	pip-audit -r requirements.txt
ui:  ## Browser audits (server must be running on :8000)
	node tools/ui_audit.cjs http://localhost:8000/ && node tools/ui_functional.cjs http://localhost:8000/
