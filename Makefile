VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test vet docker binary-via-docker install clean

build: ## Build ./bin/abusebot (needs Go 1.26+)
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/abusebot ./cmd/abusebot

test: ## Run the tests with the race detector
	go test -race ./...

vet:
	go vet ./...

docker: ## Build the Docker image
	docker build --build-arg VERSION=$(VERSION) -t abusebot:latest .

binary-via-docker: ## Build ./bin/abusebot without installing Go
	docker build --build-arg VERSION=$(VERSION) --target export --output bin .

install: ## Install binary, unit and example config (run as root)
	install -m 0755 bin/abusebot /usr/local/bin/abusebot
	install -d -m 0750 /etc/abusebot
	test -f /etc/abusebot/config.yml || install -m 0640 config.example.yml /etc/abusebot/config.yml
	test -f /etc/abusebot/abusebot.env || install -m 0600 .env.example /etc/abusebot/abusebot.env
	install -m 0644 deploy/systemd/abusebot.service /etc/systemd/system/abusebot.service
	id abusebot >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin abusebot
	chgrp abusebot /etc/abusebot /etc/abusebot/config.yml
	systemctl daemon-reload
	@echo "Edit /etc/abusebot/config.yml and /etc/abusebot/abusebot.env, then: systemctl enable --now abusebot"

clean:
	rm -rf bin
