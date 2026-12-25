BINARY := iamsentry
BIN_DIR := bin

.PHONY: all build test vet fmt fmt-check clean install crossplane-e2e hooks

all: fmt-check vet test build

build:
	go build -o $(BIN_DIR)/$(BINARY) ./cmd/iamsentry

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

fmt-check:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt needed on:"; echo "$$unformatted"; exit 1; \
	fi

# Needs Docker; not part of `all`. UPDATE=1 rewrites the fixtures.
crossplane-e2e: build
	./testdata/crossplane/e2e.sh

# Rejects non-Conventional-Commit subjects locally; CI checks them too.
hooks:
	git config core.hooksPath .githooks

install:
	go install ./cmd/iamsentry

clean:
	rm -rf $(BIN_DIR)
