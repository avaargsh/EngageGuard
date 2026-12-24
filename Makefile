# Local development tasks for the EngageGuard module.
# Requires GNU Make. BSD make cannot parse this file.

ifeq ($(MAKE_VERSION),)
$(error This Makefile requires GNU Make. Install GNU Make and run it as 'make'.)
endif

SHELL := /bin/sh
.DEFAULT_GOAL := help
.PHONY: help check-go fmt-check vet test build clean

# Use only the go binary on PATH. Never download another toolchain.
export GOTOOLCHAIN := local

# Prefer a toolchain directive when go.mod has one; otherwise the go directive.
GO_REQUIRED := $(shell awk '$$1 == "toolchain" && $$2 ~ /^go[0-9]/ { v = $$2; sub(/^go/, "", v); print v; found = 1; exit } $$1 == "go" && $$2 ~ /^[0-9]/ { if (!g) g = $$2 } END { if (!found) print g }' go.mod)

help:
	@echo "EngageGuard local development (requires GNU Make)"
	@echo ""
	@echo "Go: $(GO_REQUIRED) or newer, from the toolchain directive in go.mod or, if absent, the go directive."
	@echo "GOTOOLCHAIN=local. An older go fails. This Makefile does not download a toolchain."
	@echo ""
	@echo "Targets:"
	@echo "  help       Show this message (default)"
	@echo "  fmt-check  Fail if 'gofmt -l .' is non-empty. Does not rewrite files."
	@echo "  vet        go vet ./..."
	@echo "  test       go test ./..."
	@echo "             PostgreSQL tests skip unless GUARD_PG_DSN is set."
	@echo "  build      go build ./...  (compile-check packages and commands; no installed executables)"
	@echo "  clean      go clean ./..."

check-go:
	@set -eu; \
	req='$(GO_REQUIRED)'; \
	if [ -z "$$req" ]; then \
		printf '%s\n' "error: go.mod has no readable go or toolchain version." >&2; \
		exit 1; \
	fi; \
	if ! command -v go >/dev/null 2>&1; then \
		printf '%s\n' "error: Go $$req or newer is required (go.mod). No go binary is on PATH." >&2; \
		printf '%s\n' "error: GOTOOLCHAIN=local; this Makefile will not download a Go toolchain." >&2; \
		exit 1; \
	fi; \
	if ! got=$$(go env GOVERSION 2>/dev/null); then \
		printf '%s\n' "error: 'go env GOVERSION' failed. Install Go $$req or newer." >&2; \
		printf '%s\n' "error: GOTOOLCHAIN=local; this Makefile will not download a Go toolchain." >&2; \
		exit 1; \
	fi; \
	case "$$got" in \
		go[0-9]*) num=$${got#go}; num=$${num%% *} ;; \
		*) \
			printf '%s\n' "error: installed Go reported '$$got', which is not a release version." >&2; \
			printf '%s\n' "error: install Go $$req or newer. GOTOOLCHAIN=local; a toolchain will not be downloaded." >&2; \
			exit 1 ;; \
	esac; \
	set +e; \
	awk -v got="$$num" -v req="$$req" 'BEGIN { \
		if (split(got, g, ".") < 2 || split(req, r, ".") < 2) exit 2; \
		for (i = 1; i <= 3; i++) { \
			gv = (i in g ? g[i] : "0"); \
			rv = (i in r ? r[i] : "0"); \
			if (gv !~ /^[0-9]+$$/ || rv !~ /^[0-9]+$$/) exit 2; \
			gv += 0; rv += 0; \
			if (gv > rv) exit 0; \
			if (gv < rv) exit 1; \
		} \
		exit 0; \
	}'; \
	status=$$?; \
	set -e; \
	if [ "$$status" -eq 1 ]; then \
		printf '%s\n' "error: installed Go $$num is older than go.mod requires ($$req)." >&2; \
		printf '%s\n' "error: install Go $$req or newer. GOTOOLCHAIN=local; this Makefile will not download a newer toolchain." >&2; \
		exit 1; \
	fi; \
	if [ "$$status" -ne 0 ]; then \
		printf '%s\n' "error: cannot compare installed Go '$$got' with required $$req." >&2; \
		printf '%s\n' "error: install Go $$req or newer. GOTOOLCHAIN=local; this Makefile will not download a toolchain." >&2; \
		exit 1; \
	fi

fmt-check: check-go
	@set -eu; \
	tmp=$$(mktemp); \
	trap 'rm -f "$$tmp"' EXIT; \
	gofmt -l . > "$$tmp"; \
	if [ -s "$$tmp" ]; then \
		printf '%s\n' "gofmt -l reported unformatted Go files. This target does not rewrite them:"; \
		cat "$$tmp"; \
		exit 1; \
	fi; \
	printf '%s\n' "gofmt -l: no unformatted Go files"

vet: check-go
	go vet ./...

test: check-go
	go test ./...

build: check-go
	go build ./...

clean: check-go
	go clean ./...
