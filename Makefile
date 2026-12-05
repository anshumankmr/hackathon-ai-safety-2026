COMPOSE ?= $(shell if docker compose version >/dev/null 2>&1; then echo docker compose; else echo docker-compose; fi)
.PHONY: setup build up down reset test unit config stats logs
setup:
	@test -f .env || cp .env.example .env
build: setup
	$(COMPOSE) build
up: setup
	$(COMPOSE) up -d --wait --wait-timeout 300
config: setup
	$(COMPOSE) config --quiet
down:
	$(COMPOSE) down --remove-orphans
# Explicitly destructive: deletes only this Compose project's disposable named volumes.
reset:
	$(COMPOSE) down --volumes --remove-orphans
test:
	python3 scripts/verify_exposure.py "$(COMPOSE)"
	$(COMPOSE) --profile test run --rm --no-deps test-runner
unit:
	python -m pytest -q tests/unit
stats:
	@mkdir -p reports
	$(COMPOSE) ps -q | xargs docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}' | tee reports/resources.txt
logs:
	$(COMPOSE) logs --tail=100

.PHONY: admin-setup token
# Existing installations only: brief identity-provider outage; no volume reset.
admin-setup:
	python3 scripts/enable_admin.py "$(COMPOSE)"
token:
	python3 scripts/issue_token.py --username "$(or $(LAB_USER),researcher)"

# Use the editable local test environment when present; otherwise activate your env first.
DATASET_PYTHON ?= $(shell if test -x .venv/bin/python; then echo .venv/bin/python; else echo python3; fi)
.PHONY: datasets datasets-check datasets-export
# Offline: regenerates from checked-in source excerpts and authored scenario seeds.
datasets:
	$(DATASET_PYTHON) scripts/build_datasets.py
datasets-check:
	$(DATASET_PYTHON) scripts/validate_datasets.py
datasets-export:
	$(DATASET_PYTHON) scripts/export_evaluation.py

.PHONY: datasets-sources-check
# Explicit network operation; normal build/validation/export remain offline.
datasets-sources-check:
	$(DATASET_PYTHON) scripts/verify_dataset_sources.py

.PHONY: simulate
simulate:
	python3 scripts/run_simulations.py

.PHONY: experiment
experiment:
	$(DATASET_PYTHON) -m src.experiments.run
