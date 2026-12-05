# Local developer checks. Tools are pinned in tools/go.mod. All targets are
# offline except `vuln` (queries vuln.go.dev) and first-time module downloads.
SHELL := /bin/bash
GO ?= go
TOOL := $(GO) tool -modfile=tools/go.mod
FUZZTIME ?= 10s
PLATFORMS := linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64

.PHONY: help check fmt-check vet test race lint vuln fuzz build-all repro-check docker clean

help: ## Show targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

check: fmt-check vet test race lint vuln ## Run the standard pre-PR checks

fmt-check: ## Fail if any file needs gofmt
	@out="$$(gofmt -l .)"; if [ -n "$$out" ]; then echo "$$out"; exit 1; fi

vet: ## go vet
	$(GO) vet ./...

test: ## Unit and loopback integration tests
	$(GO) test -count=1 ./...

race: ## Tests with the race detector
	$(GO) test -race -count=1 ./...

lint: ## golangci-lint (pinned, v2 config)
	$(TOOL) golangci-lint config verify
	$(TOOL) golangci-lint run ./...

vuln: ## govulncheck (pinned; contacts vuln.go.dev)
	$(TOOL) govulncheck ./...

fuzz: ## Bounded fuzzing of every Fuzz* target (FUZZTIME per target)
	@set -e; for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
	    echo "== $$pkg $$f"; $(GO) test $$pkg -run '^$$' -fuzz "^$$f$$" -fuzztime $(FUZZTIME); \
	  done; done

build-all: ## Cross-compile the CLI for all supported platforms into ./dist
	@set -e; for p in $(PLATFORMS); do os=$${p%/*}; arch=$${p#*/}; ext=; [ $$os = windows ] && ext=.exe; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch $(GO) build -trimpath -o ./dist/test-tls-protocols-$$os-$$arch$$ext ./cmd/test-tls-protocols; \
	  echo "built $$os/$$arch"; done

repro-check: ## Build twice (second with -a) and require bit-identical output
	@set -e; tmp=$$(mktemp -d); \
	  CGO_ENABLED=0 $(GO) build -trimpath -o $$tmp/a ./cmd/test-tls-protocols; \
	  CGO_ENABLED=0 $(GO) build -trimpath -a -o $$tmp/b ./cmd/test-tls-protocols; \
	  if cmp -s $$tmp/a $$tmp/b; then echo "reproducible: $$(shasum -a 256 $$tmp/a | cut -d' ' -f1)"; else echo "NOT reproducible"; exit 1; fi

docker: ## Build images and run offline smoke tests
	docker build -f Dockerfile-go -t test-tls-protocols-go:local .
	docker run --rm --network none test-tls-protocols-go:local | grep -q Tls13
	test "$$(docker image inspect -f '{{.Config.User}}' test-tls-protocols-go:local)" = "nonroot:nonroot"
	docker build -f Dockerfile -t test-tls-protocols-ps:local .
	docker run --rm --network none test-tls-protocols-ps:local "Import-Module Test-TlsProtocols; if (-not (Get-Command Test-TlsProtocols)) { exit 1 }"

clean: ## Remove ./dist build outputs
	rm -rf ./dist
