.PHONY: dev test lint format seed clean

PYTHON=.venv/Scripts/python.exe
PIP=.venv/Scripts/pip.exe
UVICORN=.venv/Scripts/uvicorn.exe
PYTEST=.venv/Scripts/pytest.exe
RUFF=.venv/Scripts/ruff.exe
BLACK=.venv/Scripts/black.exe

## ── Development ──────────────────────────────────────────────────────────────

dev:
	$(UVICORN) app.main:app --reload --host 0.0.0.0 --port 8000

## ── Testing ──────────────────────────────────────────────────────────────────

test:
	$(PYTEST) tests/ -v --tb=short

test-unit:
	$(PYTEST) tests/test_algorithms.py -v --tb=short

test-api:
	$(PYTEST) tests/test_api.py -v --tb=short

## ── Code Quality ─────────────────────────────────────────────────────────────

lint:
	$(RUFF) check app/ scripts/ tests/

format:
	$(BLACK) app/ scripts/ tests/

## ── Database ─────────────────────────────────────────────────────────────────

seed:
	$(PYTHON) -m scripts.seed_demo

## ── Docker ───────────────────────────────────────────────────────────────────

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f api

## ── Cleanup ──────────────────────────────────────────────────────────────────

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; \
	find . -name "*.pyc" -delete 2>/dev/null; \
	echo "Cleaned."
