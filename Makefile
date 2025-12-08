
CONTAINER_NAME := kubequic
IMAGE_NAME := "$(CONTAINER_NAME):latest"
PORT := 8443
GO_VERSION := $(shell grep '^go ' go.mod | awk '{print $$2}')

## Building

.PHONY: image-build

image-build:
	docker build --build-arg GO_VERSION=$(GO_VERSION) -t $(IMAGE_NAME) . -f docker/Dockerfile

## Testing

.PHONY: unit-test coverage coverage-report

COVERAGE_DIR := coverage
COVERAGE_OUT := $(COVERAGE_DIR)/coverage.out
COVERAGE_REPORT := $(COVERAGE_DIR)/coverage.html

unit-test:
	go test -v ./... -race

coverage:
	mkdir -p $(COVERAGE_DIR)
	go test -coverprofile=$(COVERAGE_OUT) ./...
	go tool cover -func=$(COVERAGE_OUT)

coverage-report: coverage
	go tool cover -html=$(COVERAGE_OUT) -o $(COVERAGE_REPORT)
	@echo "Coverage report generated at $(COVERAGE_REPORT)"
	open $(COVERAGE_REPORT)

## Linting

.PHONY: lint lint-fix

lint:
	golangci-lint run --timeout=5m

lint-fix:
	golangci-lint run --fix

## Containers

.PHONY: container-run clean clean-container

container-run: clean-container
	docker run --name $(CONTAINER_NAME) -p "$(PORT):$(PORT)/udp" $(IMAGE_NAME)

clean: clean-container
    docker images -q $(IMAGE_NAME) | xargs -r docker rmi -f

clean-container:
	docker rm -f $(CONTAINER_NAME) 2>/dev/null || true
