VERSION ?= 0.2.0
GO ?= go
GOTOOLCHAIN ?= local
LDFLAGS := -s -w -X "main.version=$(VERSION)"
DIST_DIR := dist
PYTHON ?= .venv/bin/python
PYTEST := .venv/bin/pytest
RUFF := .venv/bin/ruff

.PHONY: all build build-all test test-go test-py vet lint clean lab-telemetry rehearsal-nas

all: build test

build:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap ./cmd/pqcmap

build-all:
	@mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=linux   GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap-linux-amd64 ./cmd/pqcmap
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=linux   GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap-linux-arm64 ./cmd/pqcmap
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=darwin  GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap-darwin-amd64 ./cmd/pqcmap
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=darwin  GOARCH=arm64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap-darwin-arm64 ./cmd/pqcmap
	CGO_ENABLED=0 GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=windows GOARCH=amd64 $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(DIST_DIR)/pqcmap-windows-amd64.exe ./cmd/pqcmap

test: test-go test-py

test-go:
	GOTOOLCHAIN=$(GOTOOLCHAIN) $(GO) test -count=1 -race -p 8 ./...

test-py:
	$(PYTEST) -v -W error::DeprecationWarning analyzer/tests

vet:
	GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=linux GOARCH=amd64 $(GO) vet ./...
	GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=windows GOARCH=amd64 $(GO) vet ./...
	GOTOOLCHAIN=$(GOTOOLCHAIN) GOOS=darwin GOARCH=arm64 $(GO) vet ./...
	GOTOOLCHAIN=$(GOTOOLCHAIN) $(GO) mod tidy -diff

lint: vet
	$(RUFF) check analyzer scripts/check_release_drift.py scripts/verify_python_dist.py scripts/render_homebrew_formula.py
	shellcheck --norc -s bash scripts/*.sh lab/configs/mldsa-ca/init-mldsa-ca.sh lab/configs/reverse-proxy/pmtu-check.sh docs/demo/*.sh
	$(PYTHON) scripts/check_release_drift.py

lab-telemetry:
	./scripts/run-pqcmap-lab.sh telemetry

rehearsal-nas:
	./scripts/nas-pqcmap-rehearsal.sh

clean:
	rm -rf $(DIST_DIR)
