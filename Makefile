# filharmony-web: the web front end.

.PHONY: all test clean

all:
	@mkdir -p bin
	go build -o bin/filharmony-web ./cmd/filharmony-web

test:
	go vet ./...
	go test -race -timeout 30m ./...

clean:
	rm -rf bin
