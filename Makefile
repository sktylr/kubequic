.PHONY: lint

lint:
	golangci-lint run --timeout=5m
