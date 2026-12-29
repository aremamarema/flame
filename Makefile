VERSION ?= 0.1.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
GO      ?= go
LDFLAGS := -s -w -X flame/internal/version.Version=$(VERSION) -X flame/internal/version.Commit=$(COMMIT)

.PHONY: build test vet release clean

# Native binaries for the current OS.
build:
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/flame ./cmd/flame
	$(GO) build -ldflags "$(LDFLAGS)" -o bin/flame-node ./cmd/flame-node

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

# Static Linux binaries expected by install.sh (bin/flame-linux-<arch>,
# bin/flame-node-linux-<arch>) and published by the panel under /download/.
release:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/flame-linux-amd64 ./cmd/flame
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/flame-node-linux-amd64 ./cmd/flame-node
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/flame-linux-arm64 ./cmd/flame
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/flame-node-linux-arm64 ./cmd/flame-node

clean:
	rm -rf bin
