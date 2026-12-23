# Build and run Flapmon. `make help` lists targets.

BIN     := bin
FLAPMON := $(BIN)/flapmon
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
TAGS ?=          # e.g. TAGS=kafka for the Kafka source, sink and exporter
GO_FILES := $(shell find . -name '*.go' -not -path './bin/*') $(shell find internal -name '*.json' -o -name '*.txt') go.mod

.PHONY: help build dist test test-race run replay check clean

help: ## Show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-10s %s\n", $$1, $$2}'

build: $(FLAPMON) ## Build bin/flapmon for this machine

$(FLAPMON): $(GO_FILES)
	@mkdir -p $(BIN)
	CGO_ENABLED=0 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)" -o $@ ./cmd/flapmon

dist: ## Static Linux binaries: bin/flapmon-linux-{amd64,arm64}
	@mkdir -p $(BIN)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)" -o $(BIN)/flapmon-linux-amd64 ./cmd/flapmon
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags "$(TAGS)" -ldflags "$(LDFLAGS)" -o $(BIN)/flapmon-linux-arm64 ./cmd/flapmon

test: ## Run unit and end-to-end tests
	go test ./...

test-race: ## Run tests with the race detector
	go test -race ./...

check: build ## Validate the example configuration
	$(FLAPMON) config check --config examples/flapmon.json

run: build ## Run the daemon with examples/flapmon.json (HTTP :8514, syslog :5514, state in .flapmon/)
	$(FLAPMON) run --config examples/flapmon.json

replay: build ## Replay examples/sample.log and list the alerts it raises
	$(FLAPMON) replay --config examples/flapmon.json --learn 10m examples/sample.log

clean: ## Remove build output and local state
	rm -rf $(BIN) .flapmon
