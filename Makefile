# Development tasks. CI runs the same commands, so a green `make check` here
# should mean a green pipeline there.
#
# There is deliberately no clean target: build output goes to bin/, which is
# gitignored, and this file does not delete directories on anyone's behalf.

GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all
all: check build

.PHONY: build
build:
	$(GO) build -ldflags "-X main.version=$(VERSION)" -o bin/secday ./cmd/secday

.PHONY: test
test:
	$(GO) test -race -count=1 ./...

.PHONY: vet
vet:
	$(GO) vet ./...

.PHONY: fmt
fmt:
	$(GO) fmt ./...

.PHONY: check
check: vet test

# Scan this repository the way CI does.
#
# Requires gitleaks, govulncheck, and osv-scanner v2 — note the /v2 in the
# module path. Installing the v1 path gives a binary whose "scan source"
# reads "source" as a directory name and fails confusingly.
#   go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest
.PHONY: selfscan
selfscan:
	gitleaks detect --source . --config .gitleaks.toml --redact --verbose --exit-code 1
	osv-scanner scan source --recursive .
	govulncheck ./...
