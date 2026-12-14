SHELL := /bin/bash
.PHONY: setup dev demo test e2e golden verify fixtures fmt lint typecheck

setup:
	cd backend && uv python install 3.12 && uv sync
	cd frontend && pnpm install

dev:
	@echo "Start backend, worker, and frontend dev servers"
	$(MAKE) -j3 dev-backend dev-worker dev-frontend

dev-backend:
	cd backend && uv run uvicorn scamhunter.main:app --reload --host 127.0.0.1 --port 8000

dev-worker:
	cd backend && uv run arq scamhunter.worker.WorkerSettings

dev-frontend:
	cd frontend && pnpm dev

demo:
	DEMO_MODE=1 TEST_MODE=1 $(MAKE) dev

fmt:
	cd backend && uv run ruff format . ../tools && uv run ruff check --fix . ../tools
	cd frontend && pnpm fmt

lint:
	cd backend && uv run ruff check . ../tools
	cd frontend && pnpm lint

typecheck:
	cd backend && uv run pyright
	cd frontend && pnpm typecheck

test:
	cd backend && uv run pytest tests/unit tests/integration
	cd frontend && pnpm test

golden:
	@if ls backend/tests/golden/test_*.py >/dev/null 2>&1; then \
		cd backend && uv run pytest tests/golden -v; \
	else \
		echo "No golden test files yet."; \
	fi

e2e:
	@if [ -d e2e ] && [ -f e2e/package.json ]; then \
		cd e2e && pnpm test; \
	elif [ -f frontend/playwright.config.ts ]; then \
		cd frontend && pnpm exec playwright test; \
	else \
		echo "No e2e suite configured yet."; \
	fi

fixtures:
	@if [ -f tools/fixtures/generate_all.py ]; then \
		cd backend && uv run python ../tools/fixtures/generate_all.py; \
	else \
		echo "Fixture generators will be added in Phase 2."; \
	fi

verify: lint typecheck test golden e2e
