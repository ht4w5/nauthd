NAME ?= nauthd
VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
BUILD_DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
DIRTY ?= $(shell if [ -n "$$(git status --porcelain 2>/dev/null)" ]; then echo true; else echo false; fi)
CONFIG ?= ./config.yaml

BIN_DIR ?= bin
BIN := $(BIN_DIR)/$(NAME)
IDENTITY_PKG := github.com/ht4w5/nauthd/internal/identity
LDFLAGS := -s -w \
	-X $(IDENTITY_PKG).name=$(NAME) \
	-X $(IDENTITY_PKG).version=$(VERSION) \
	-X $(IDENTITY_PKG).commit=$(COMMIT) \
	-X $(IDENTITY_PKG).buildDate=$(BUILD_DATE) \
	-X $(IDENTITY_PKG).dirtyFlag=$(DIRTY)

.PHONY: build test test-race lint run dry-run test-sources clean

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/nauthd

test:
	go test ./...

test-race:
	go test -race ./...

lint:
	go vet ./...
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "gofmt needed:"; echo "$$unformatted"; exit 1; fi

run: build
	$(BIN) --config $(CONFIG)

dry-run: build
	$(BIN) --config $(CONFIG) --dry-run

test-sources: build
	$(BIN) --config $(CONFIG) --test-sources

clean:
	rm -rf $(BIN_DIR)
