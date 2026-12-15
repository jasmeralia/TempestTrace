PYTHON ?= python3

# Shape capture (see docs/shape-capture.md). Override on the command line, e.g.
#   make capture-shape CAPTURE_ROOT="C:/ProgramData/obs-studio" CAPTURE_NAME=programdata
#   make capture-all CAPTURE_LABEL=signed-in CAPTURE_FLAGS=--fingerprint-values
# On Windows without a python3.14 executable, use CAPTURE_PYTHON="py -3.14".
CAPTURE_PYTHON ?= python3.14
CAPTURE_DIR ?= F:/Downloads/TempestTrace
CAPTURE_NAME ?= obs-shape
CAPTURE_LABEL ?= capture
CAPTURE_FLAGS ?=
CAPTURE_ENV_ROOTS ?= ProgramData APPDATA LOCALAPPDATA
CAPTURE_MATCHES ?= obs-studio lovense
ifdef APPDATA
CAPTURE_ROOT ?= $(APPDATA)/obs-studio
endif

.PHONY: deps lint lintfix test screenshots capture-shape capture-all capture-listing capture-diff

deps:
	$(PYTHON) -m pip install -r requirements-dev.txt

lint:
	$(PYTHON) -m ruff check src/ scripts/ tests/
	$(PYTHON) -m ruff format --check src/ scripts/ tests/
	$(PYTHON) -m mypy src/tempesttrace/ scripts/

lintfix:
	$(PYTHON) -m ruff check --fix src/ scripts/ tests/
	$(PYTHON) -m ruff format src/ scripts/ tests/

test:
	$(PYTHON) -m pytest tests/ --cov=src/tempesttrace --cov=scripts --cov-report=term-missing --cov-report=xml:coverage.xml --junitxml=junit.xml

screenshots: deps
	QT_QPA_PLATFORM=offscreen $(PYTHON) tools/screenshots/generate_readme_screenshots.py

capture-shape:
	$(if $(CAPTURE_ROOT),,$(error CAPTURE_ROOT is not set; pass the OBS folder to inspect))
	$(CAPTURE_PYTHON) tools/shape_capture.py "$(CAPTURE_ROOT)" --output-dir "$(CAPTURE_DIR)" --name "$(CAPTURE_NAME)" $(CAPTURE_FLAGS)

# Find every obs-studio and lovense folder under ProgramData, APPDATA and LOCALAPPDATA, then
# write one file listing plus one shape report per folder. Run it once per state.
capture-all:
	$(CAPTURE_PYTHON) tools/shape_listing.py capture $(foreach r,$(CAPTURE_ENV_ROOTS),--env-root $(r)) $(foreach m,$(CAPTURE_MATCHES),--match $(m)) --output-dir "$(CAPTURE_DIR)" --label "$(CAPTURE_LABEL)" $(CAPTURE_FLAGS)

# Listing only (no shape reports): a quick before/after to see which files change.
capture-listing:
	$(CAPTURE_PYTHON) tools/shape_listing.py snapshot $(foreach r,$(CAPTURE_ENV_ROOTS),--env-root $(r)) $(foreach m,$(CAPTURE_MATCHES),--match $(m)) --output-dir "$(CAPTURE_DIR)" --name "listing-$(CAPTURE_LABEL)"

# make capture-diff BEFORE=F:/Downloads/TempestTrace/listing-a-....json AFTER=...
capture-diff:
	$(if $(BEFORE),,$(error BEFORE is not set))
	$(if $(AFTER),,$(error AFTER is not set))
	$(CAPTURE_PYTHON) tools/shape_listing.py diff "$(BEFORE)" "$(AFTER)"
