BINARY  := global-egress
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Local development config; ignored by git.
LOCAL_CONFIG ?= config.local.toml

IMAGE        ?= global-egress
DOCKER_IMAGE ?= $(IMAGE)

.PHONY: all build build-release install test fmt fmtcheck clippy check run inspect relays tor probe clean docker docker-run

all: check build

build:
	GLOBAL_EGRESS_VERSION=$(VERSION) cargo build
	mkdir -p bin
	cp target/debug/$(BINARY) bin/$(BINARY)

build-release:
	GLOBAL_EGRESS_VERSION=$(VERSION) cargo build --release --locked
	mkdir -p dist
	cp target/release/$(BINARY) dist/$(BINARY)

docker:
	docker build \
		--build-arg VERSION=$(VERSION) \
		-t $(DOCKER_IMAGE):$(VERSION) \
		-t $(DOCKER_IMAGE):latest \
		.

docker-run: docker
	docker run --rm $(DOCKER_IMAGE):$(VERSION) version

install: build-release
	install -m 0755 dist/$(BINARY) /usr/local/bin/$(BINARY)

test:
	cargo test --locked

fmt:
	cargo fmt --all

fmtcheck:
	cargo fmt --all -- --check

clippy:
	cargo clippy --all-targets --locked -- -D warnings

check: fmtcheck clippy test

run: build
	./bin/$(BINARY) serve -config $(LOCAL_CONFIG)

inspect: build
	./bin/$(BINARY) inspect -catalog $(CATALOG)

relays: build
	./bin/$(BINARY) relays -cache .local-state/relays.json

tor: build
	./bin/$(BINARY) tor

probe: build
	./bin/$(BINARY) probe -catalog $(CATALOG) -limit $(or $(LIMIT),25) -concurrency $(or $(CONCURRENCY),8)

clean:
	rm -rf bin dist
	cargo clean
