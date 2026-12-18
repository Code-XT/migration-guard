BIN      := bin/migration-guard
VERSION  ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS  := -s -w -X github.com/migration-guard/migration-guard/internal/cli.Version=$(VERSION)
PG_IMAGE ?= postgres:16-alpine
PG_PORT  ?= 55432

.PHONY: build test test-race test-integration pg-up pg-down examples lint docker

build:
	CGO_ENABLED=1 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/migration-guard

test:
	go test ./...

test-race:
	go test -race ./...

# Integration tests need a PostgreSQL server whose role can CREATE DATABASE.
#   make pg-up test-integration pg-down
test-integration:
	MG_TEST_DSN="$${MG_TEST_DSN:-postgres://postgres:postgres@127.0.0.1:$(PG_PORT)/postgres?sslmode=disable}" \
		go test -count=1 -v -run 'Integration|Execute' ./...

pg-up:
	docker run -d --rm --name mg-test-pg -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:$(PG_PORT):5432 $(PG_IMAGE)
	@until docker exec mg-test-pg pg_isready -U postgres >/dev/null 2>&1; do sleep 0.5; done; sleep 1

pg-down:
	-docker stop mg-test-pg

# Run the binary against every example (exit 1 is expected for unsafe ones;
# every rewrite must verify).
examples: build
	@for f in examples/0*.sql; do \
		echo "== $$f"; ./$(BIN) analyze $$f --schema examples/schema.sql; echo "exit $$?"; \
		./$(BIN) fix $$f --schema examples/schema.sql -o /dev/null || exit 1; \
	done

lint:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && exit 1)
	go vet ./...

docker:
	docker build --build-arg VERSION=$(VERSION) -t migration-guard:$(VERSION) .
