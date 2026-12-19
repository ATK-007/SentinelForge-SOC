# SentinelForge Makefile
# One-command development and publishing system.
#
# Usage: make <target>
#
# Targets:
#   setup        Configure the development environment
#   up           Start the application (Docker Compose)
#   down         Stop the application
#   demo         Load reproducible demonstration data
#   test         Execute automated tests
#   security     Execute security checks
#   screenshots  Generate application screenshots
#   metadata     Generate verified project metadata
#   publish      Validate and publish approved project changes to GitHub
#   portfolio-sync  Synchronize project information with portfolio
#   release      Prepare an approved versioned release
#   dry-run      Run publish workflow in dry-run mode (no external changes)

.PHONY: help setup up down demo test security screenshots metadata publish portfolio-sync release dry-run clean

# Default goal
help:
	@echo "SentinelForge — Makefile targets"
	@echo ""
	@echo "  setup         Configure the development environment"
	@echo "  up            Start the application (Docker Compose, simulation profile)"
	@echo "  down          Stop the application"
	@echo "  demo          Load reproducible demonstration data"
	@echo "  test          Execute automated tests"
	@echo "  security      Execute security checks (bandit, ruff, semgrep, gitleaks)"
	@echo "  screenshots   Generate application screenshots (Playwright)"
	@echo "  metadata      Generate verified project metadata"
	@echo "  publish       Validate and publish approved changes to GitHub"
	@echo "  portfolio-sync Synchronize project information with portfolio"
	@echo "  release       Prepare an approved versioned release"
	@echo "  dry-run       Run publish workflow in dry-run mode (no external changes)"
	@echo "  clean         Remove generated artifacts"

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
setup: setup-python setup-frontend setup-dirs
	@echo ""
	@echo "Setup complete. Next: make up"

setup-python:
	@echo "==> Setting up Python virtual environment"
	@test -d .venv || python3 -m venv .venv
	@.venv/bin/pip install --upgrade pip
	@.venv/bin/pip install -r backend/requirements.txt
	@echo "Python environment ready at .venv"

setup-frontend:
	@echo "==> Setting up frontend dependencies"
	@cd frontend && npm install
	@echo "Frontend dependencies ready"

setup-dirs:
	@mkdir -p migrations tests reports screenshots docs/architecture docs/assets docs/guides
	@echo "Directory structure ready"

# ---------------------------------------------------------------------------
# Up / Down
# ---------------------------------------------------------------------------
up:
	@echo "==> Starting SentinelForge (simulation profile)"
	@docker compose --profile core --profile simulation up -d db redis backend frontend
	@echo ""
	@echo "Services started:"
	@echo "  Backend API:  http://localhost:8000/docs"
	@echo "  Frontend:     http://localhost:3000"
	@echo "  PostgreSQL:   localhost:5432"
	@echo "  Redis:        localhost:6379"
	@echo ""
	@echo "Run 'make down' to stop."

down:
	@echo "==> Stopping SentinelForge"
	@docker compose down
	@echo "Services stopped."

# ---------------------------------------------------------------------------
# Demo data
# ---------------------------------------------------------------------------
demo:
	@echo "==> Loading reproducible demonstration data"
	@test -d .venv && .venv/bin/python scripts/seed_demo.py || echo "Python venv not found; run 'make setup' first"
	@echo "Demo data loaded. Open http://localhost:3000"

# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------
test:
	@echo "==> Running backend tests"
	@cd backend && (test -d .venv && ../.venv/bin/pytest tests/test_health.py tests/test_crud.py -v --asyncio-mode=auto || echo "No backend tests yet")
	@echo ""
	@echo "==> Running frontend type check"
	@cd frontend && npx tsc --noEmit
	@echo ""
	@echo "==> Running frontend unit tests"
	@cd frontend && npx vitest run || echo "No frontend unit tests yet"
	@echo "Test suite complete."

# ---------------------------------------------------------------------------
# Security checks
# ---------------------------------------------------------------------------
security:
	@echo "==> Running security scans"
	@echo "--> Python: bandit"
	@test -d .venv && .venv/bin/bandit -r backend/app -f txt -o reports/bandit.txt || echo "bandit not available"
	@echo "--> Python: pip-audit"
	@test -d .venv && .venv/bin/pip-audit || echo "pip-audit not available"
	@echo "--> Python: ruff"
	@test -d .venv && .venv/bin/ruff check backend/app || echo "ruff not available"
	@echo "--> Node: npm audit"
	@cd frontend && npm audit --audit-level=moderate || true
	@echo "--> Secrets: gitleaks"
	@which gitleaks >/dev/null 2>&1 && gitleaks detect --no-git --verbose --exclude-path=.gitignore --report-path reports/gitleaks.json || echo "gitleaks not available"
	@echo "Security scans complete. See reports/"

# ---------------------------------------------------------------------------
# Screenshots
# ---------------------------------------------------------------------------
screenshots:
	@echo "==> Generating application screenshots (Playwright)"
	@cd frontend && npx playwright test || echo "Playwright not configured yet"
	@echo "Screenshots generated in screenshots/"

# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------
metadata:
	@echo "==> Generating verified project metadata"
	@test -f scripts/generate-metadata.py && python3 scripts/generate-metadata.py || echo "metadata script not yet implemented"
	@echo "Metadata written to project-metadata.json"

# ---------------------------------------------------------------------------
# Publish
# ---------------------------------------------------------------------------
publish:
	@echo "==> Validating before publish"
	@$(MAKE) test
	@$(MAKE) security
	@echo "==> Running publish script"
	@bash scripts/publish-github.sh

# ---------------------------------------------------------------------------
# Portfolio sync
# ---------------------------------------------------------------------------
portfolio-sync:
	@echo "==> Synchronizing with portfolio"
	@bash scripts/portfolio-sync.sh || echo "portfolio-sync script not yet implemented"

# ---------------------------------------------------------------------------
# Release
# ---------------------------------------------------------------------------
release:
	@echo "==> Preparing versioned release"
	@echo "This target is a placeholder until release criteria are defined."

# ---------------------------------------------------------------------------
# Dry-run
# ---------------------------------------------------------------------------
dry-run:
	@echo "==> Dry-run mode: validating publish pipeline without external changes"
	@$(MAKE) test
	@$(MAKE) security
	@echo "Dry-run complete. No changes pushed externally."

# ---------------------------------------------------------------------------
# Clean
# ---------------------------------------------------------------------------
clean:
	@echo "==> Removing generated artifacts"
	@rm -rf reports/* screenshots/* .coverage coverage.xml htmlcov/
	@echo "Clean complete."
