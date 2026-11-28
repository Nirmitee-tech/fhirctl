.PHONY: test test-race time-fast cover bench lint build test-integration release-check
test:        ## Fast feedback: all tests, in parallel
	go test -count=1 ./...
test-race:   ## Same tests with the race detector
	go test -count=1 -race ./...
time-fast:   ## Time the fast suite: make time-fast RUNS=5 FLAGS=-race
	sh scripts/time-fast-suite.sh $(or $(RUNS),1) $(FLAGS)
cover:       ## Coverage including the tests that run the real binary
	rm -rf .cover && mkdir -p .cover/unit .cover/bin
	FHIRCTL_COVERDIR=$(CURDIR)/.cover/bin go test -count=1 -cover -coverpkg=./... ./... -args -test.gocoverdir=$(CURDIR)/.cover/unit
	go tool covdata percent -i=.cover/unit,.cover/bin
	go tool covdata textfmt -i=.cover/unit,.cover/bin -o cover.out && go tool cover -func=cover.out | tail -1
bench:
	go test -run=^$$ -bench=. -benchmem ./...
lint:
	gofmt -l . | (! grep .) && go vet ./...
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o bin/fhirctl ./cmd/fhirctl
test-integration:  ## Real HAPI FHIR servers in Docker (needs Docker; about 1 to 2 minutes)
	go test -count=1 -tags integration -v -timeout 15m ./test/integration/
release-check:  ## Validate .goreleaser.yaml and build a local snapshot (nothing is published)
	go run github.com/goreleaser/goreleaser/v2@latest check
	if command -v syft >/dev/null 2>&1; then \
		go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean --skip=publish,sign; \
	else \
		echo "syft not found: skipping SBOMs"; \
		go run github.com/goreleaser/goreleaser/v2@latest release --snapshot --clean --skip=publish,sign,sbom; \
	fi
