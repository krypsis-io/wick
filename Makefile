.PHONY: build test e2e lint coverage clean

build:
	CGO_ENABLED=0 go build -o wick ./cmd/wick

test:
	go test -race ./...

e2e:
	go test -tags e2e -count=1 -timeout 12m ./test/e2e

lint:
	golangci-lint run --timeout=5m

coverage:
	go test -race -coverprofile=coverage.out -covermode=atomic ./...
	go tool cover -html=coverage.out -o coverage.html

clean:
	rm -f wick coverage.out coverage.html
