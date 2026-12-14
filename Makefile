SHELL := /bin/bash
.PHONY: setup dev dev_backend dev_worker dev_frontend demo fmt lint typecheck test golden e2e fixtures verify du clean_heavy smoke

setup:
	cd backend && uv python install 3.12 && uv sync && uv run playwright install --only-shell chromium
	cd frontend && pnpm install

dev:
	@echo "Start backend, worker, and frontend dev servers"
	$(MAKE) -j3 dev_backend dev_worker dev_frontend

dev_backend:
	cd backend && uv run uvicorn scamhunter.main:app --reload --host 127.0.0.1 --port 8000

dev_worker:
	cd backend && uv run arq scamhunter.worker.WorkerSettings

dev_frontend:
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
		echo "Fixture generators not present."; \
	fi

smoke:
	@if [ -f tools/smoke.py ]; then \
		cd backend && uv run python ../tools/smoke.py --url "$(URL)" --api "$(API)"; \
	else \
		echo "Smoke test script will be added in Release 1."; \
	fi

du:
	@python3 -c 'import os, pathlib; \
	items = [ \
		("backend/.venv", pathlib.Path("backend/.venv")), \
		("frontend/node_modules", pathlib.Path("frontend/node_modules")), \
		("fixtures", pathlib.Path("fixtures")), \
		("backend/var", pathlib.Path("backend/var")), \
		("playwright_browsers", pathlib.Path.home() / "Library/Caches/ms-playwright"), \
		("uv_cache", pathlib.Path.home() / ".cache/uv"), \
		("pnpm_store", pathlib.Path.home() / "Library/pnpm/store"), \
		("ollama_models", pathlib.Path.home() / ".ollama/models"), \
	]; \
	total_kb = 0; \
	print("Storage usage:"); \
	for name, p in items: \
		kb = 0; \
		if p.exists(): \
			for root, dirs, files in os.walk(p, followlinks=False): \
				for f in files: \
					fp = os.path.join(root, f); \
					if not os.path.islink(fp): \
						try: kb += os.path.getsize(fp) // 1024; \
						except OSError: pass; \
		total_kb += kb; \
		print(f"  {name:24s} {kb / 1024:8.1f} MB"); \
	print(f"Total tracked paths:      {total_kb / (1024 * 1024):8.2f} GB ({total_kb / 1024:.1f} MB)")'

clean_heavy:
	rm -rf backend/.venv frontend/node_modules "$$HOME/Library/Caches/ms-playwright" "$$HOME/.cache/uv" "$$HOME/Library/pnpm/store"

verify: lint typecheck test golden e2e
