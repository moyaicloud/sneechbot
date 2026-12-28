VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet docker binary-via-docker install clean

build: ## Build ./bin/sneechbot (needs Go 1.26+)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/sneechbot ./cmd/sneechbot

test: ## Run the tests with the race detector
	go test -race ./...

vet:
	go vet ./...

docker: ## Build the Docker image
	docker build --pull --build-arg VERSION=$(VERSION) -t sneechbot:latest .

binary-via-docker: ## Build ./bin/sneechbot without installing Go
	docker build --pull --build-arg VERSION=$(VERSION) --target export --output bin .

install: ## Install it as a service, or update it (run as root, after make build)
	./bin/sneechbot setup

clean:
	rm -rf bin
