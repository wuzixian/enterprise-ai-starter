.PHONY: help fmt vet test build run docker-config up down logs clean

BINARY_NAME := enterprise-ai-bridge
BUILD_DIR := bin

help:
	@echo "Available targets:"
	@echo "  make fmt            Format Go source files"
	@echo "  make vet            Run go vet static checks"
	@echo "  make test           Run all offline unit tests with race detector"
	@echo "  make build          Compile the Go IM bridge binary to $(BUILD_DIR)/$(BINARY_NAME)"
	@echo "  make run            Run the IM bridge locally"
	@echo "  make docker-config  Validate docker-compose.yml syntax"
	@echo "  make up             Start postgres, redis, n8n and im-bridge"
	@echo "  make down           Stop and remove containers"
	@echo "  make logs           Follow im-bridge and n8n logs"
	@echo "  make clean          Remove local build artifacts"

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test -v -race -count=1 ./...

build:
	@mkdir -p $(BUILD_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BUILD_DIR)/$(BINARY_NAME) ./cmd/bridge

run:
	go run ./cmd/bridge

docker-config:
	docker compose config -q

up:
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f im-bridge n8n

clean:
	rm -rf $(BUILD_DIR) coverage.out
