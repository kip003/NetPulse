BINARY_NAME := netpulse
ALIAS_NAME  := np
CMD_PKG     := ./cmd/netpulse
BIN_DIR     := bin
VERSION    := $(shell cat VERSION 2>/dev/null || echo "dev")
COMMIT     := $(shell git rev-parse --short HEAD 2>/dev/null || echo "dev")
BUILD_DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS    := -s -w -X main.Version=$(VERSION) -X main.Commit=$(COMMIT) -X main.BuildDate=$(BUILD_DATE)

.PHONY: all build build-all test test-short vet fmt check clean install-local gpl-log gpl-check push-dev sync-public

all: check build

## Build native binary for the current OS/Arch
build:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME) $(CMD_PKG)

## Cross-compile static binaries for Linux, macOS (Intel + Apple Silicon), and Windows
build-all:
	@mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME)-linux-amd64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME)-darwin-arm64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME)-darwin-amd64 $(CMD_PKG)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY_NAME)-windows-amd64.exe $(CMD_PKG)

## Run all unit tests (including TestWindowsScriptsEncoding)
test:
	go test -race -count=1 -v ./...

## Run fast offline unit tests only (skips live network probes)
test-short:
	go test -race -short -count=1 -v ./...

## Static analysis and formatting check
vet:
	go vet ./...

fmt:
	gofmt -s -w .

## Full pre-commit verification gate (for Ouranos-Go and CI)
check: vet test-short build-all

## Install native binary and 'np' alias into ~/.local/bin (Linux/macOS)
install-local: build
	@mkdir -p $(HOME)/.local/bin
	install -m 0755 $(BIN_DIR)/$(BINARY_NAME) $(HOME)/.local/bin/$(BINARY_NAME)
	ln -sf $(HOME)/.local/bin/$(BINARY_NAME) $(HOME)/.local/bin/$(ALIAS_NAME)

## Remove compiled binaries, sync conflict files, and stray root reports
clean:
	rm -rf $(BIN_DIR)/*
	rm -f *.conflict* site_audit_report*.md site_audit_report*.html subnet_scan_report*.md netpulse_mtr_*.md

## GPLv2 Section 2(a) changelog & private dev -> public sync targets
gpl-log:
	@bash scripts/gpl-changelog.sh --update

gpl-check:
	@bash scripts/gpl-changelog.sh --check

push-dev:
	@echo "==> Pushing main to private dev remote (origin -> kip003/NetPulse-DEV)..."
	git push origin main

sync-public:
	@bash scripts/sync-public.sh

