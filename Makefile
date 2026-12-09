.PHONY: init format swagger docs build run migrate tidy test vet vulncheck

GOPATH_FIRST := $(shell go env GOPATH | awk -F':' '{print $$1}')
GOBIN := $(GOPATH_FIRST)/bin
FILES = $(shell find . -type f -name '*.go')
SWAG_DIRS = ./cmd/vendoring,./internal/httpapi,./internal/identity,./internal/organization,./internal/application,./internal/businesscheck,./internal/credential,./internal/customer,./internal/copytrading,./internal/referral,./internal/apilog,./internal/platform,./internal/marketsync,./internal/marketpolicy,./internal/predictions,./internal/walletapi,./internal/dashboard,./internal/mcp,./internal/oauth

init:
	@go install github.com/swaggo/swag/cmd/swag@v1.16.6
	@go install mvdan.cc/gofumpt@v0.9.2
	@go install golang.org/x/tools/cmd/goimports@v0.38.0
	@go install github.com/daixiang0/gci@v0.13.7

format: swagger
	@$(GOBIN)/gofumpt -w $(FILES)
	@$(GOBIN)/goimports -local github.com/EntrypointLabs/ultrafinance-vendoring-service -w $(FILES)
	@$(GOBIN)/gci write --section Standard --section Default --section "Prefix(github.com/EntrypointLabs/ultrafinance-vendoring-service)" $(FILES)

swagger:
	@$(GOBIN)/swag init -g main.go -o docs --ot go,yaml --dir $(SWAG_DIRS) --parseDependencyLevel 1

docs: swagger

build:
	@mkdir -p bin
	@CGO_ENABLED=0 go build -o bin/application ./cmd/vendoring

run:
	@go run ./cmd/vendoring

migrate:
	@go run ./cmd/vendoring migrate

tidy:
	@go mod tidy

test:
	@go test ./...

vet:
	@go vet ./...

vulncheck:
	@govulncheck ./...
