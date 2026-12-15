SHELL := /bin/bash
export PATH := $(CURDIR)/.tools/go/bin:$(CURDIR)/.tools/ssl/bin:$(PATH)
export GOTOOLCHAIN := local
export CGO_ENABLED := 1
export CGO_CFLAGS := "-I$(CURDIR)/.tools/ssl/include"
export CGO_LDFLAGS := "-L$(CURDIR)/.tools/ssl/lib"
export OPENSSL_CONF := /dev/null
export RQM_PQC_OPENSSL := $(CURDIR)/.tools/ssl/bin/openssl
.PHONY: bootstrap build test acvp demo hosts check
bootstrap:
	./scripts/bootstrap.sh
build:
	./.tools/go/bin/go mod verify
	./.tools/go/bin/go build -buildvcs=true -trimpath -ldflags="-s -w" -o bin/rqm-pqc ./cmd/rqm-pqc
	cp .tools/ssl/bin/openssl bin/openssl
test:
	(cd schemas && shasum -a 256 -c SHA256SUMS)
	./.tools/go/bin/go test -count=1 ./...
	./.tools/go/bin/go vet ./...
acvp:
	./scripts/vectors.sh
	ACVP_DIR="$(CURDIR)/.tools/acvp" ./.tools/go/bin/go test -timeout=30m -tags acvp -count=1 -v -run TestACVP ./integration/pqcrypto
demo: build
	./scripts/demo.sh
hosts: build
	./scripts/hosts.sh
check: test acvp demo hosts applications study-check
crypto:
	./.tools/go/bin/go test -v -count=1 ./integration/pqcrypto

.PHONY: release
release: build
	./scripts/release.sh

.PHONY: applications
applications: build
	./scripts/applications.sh

.PHONY: race study-check
race:
	./.tools/go/bin/go test -race -count=1 -timeout=30m ./...
study-check: build
	node --test scripts/benchmark.test.mjs
	mkdir -p artifacts
	node scripts/study.mjs rehearse "$$(mktemp -d "$$PWD/artifacts/study.XXXXXXXX")/rehearsal"
