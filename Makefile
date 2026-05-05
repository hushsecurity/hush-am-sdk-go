.PHONY: all
all: tidy vet test

.PHONY: tidy
tidy:
	@go mod tidy

.PHONY: vet
vet:
	@go vet ./...

.PHONY: test
test:
	@go test ./...

.PHONY: build
build:
	@go build ./...

.PHONY: lint
lint:
	@command -v golangci-lint >/dev/null || { echo "install golangci-lint"; exit 1; }
	@golangci-lint run

.PHONY: clean
clean:
	@go clean -testcache
