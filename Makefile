IMAGE ?= scaleway-vault-unsealer
TAG   ?= dev

.PHONY: build test vet fmt check tidy docker

build:
	go build ./...

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

check: vet test
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed on:"; gofmt -l .; exit 1)

tidy:
	go mod tidy

docker:
	docker build -t $(IMAGE):$(TAG) .
