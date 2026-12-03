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
	docker build --build-arg VERSION=$(VERSION) -t sneechbot:latest .

binary-via-docker: ## Build ./bin/sneechbot without installing Go
	docker build --build-arg VERSION=$(VERSION) --target export --output bin .

install: ## Install or update binary, unit and example config, restart if running (run as root)
	install -m 0755 bin/sneechbot /usr/local/bin/sneechbot
	install -d -m 0750 /etc/sneechbot
	test -f /etc/sneechbot/config.yml || install -m 0640 config.example.yml /etc/sneechbot/config.yml
	test -f /etc/sneechbot/sneechbot.env || install -m 0600 .env.example /etc/sneechbot/sneechbot.env
	install -m 0644 deploy/systemd/sneechbot.service /etc/systemd/system/sneechbot.service
	id sneechbot >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin sneechbot
	chgrp sneechbot /etc/sneechbot /etc/sneechbot/config.yml
	systemctl daemon-reload
	systemctl try-restart sneechbot
	@echo "Installed. Existing /etc/sneechbot/config.yml and sneechbot.env are never overwritten."
	@echo "First install: edit both files, then: systemctl enable --now sneechbot"
	@echo "Update: if sneechbot was running, it has been restarted on the new version."

clean:
	rm -rf bin
