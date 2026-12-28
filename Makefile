# Project identity comes from IDEA.md, then the git remote, then the directory.
PROJECT_NAME := $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_NAME),)
PROJECT_NAME := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)(\.git)?$$|\1|' || basename "$(PWD)")
endif
PROJECT_ORG := $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(PROJECT_ORG),)
PROJECT_ORG := $(shell git remote get-url origin 2>/dev/null | sed -E 's|.*/([^/]+)/[^/]+(\.git)?$$|\1|' || basename "$(dir $(PWD))")
endif
INTERNAL_NAME := $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md 2>/dev/null | head -n1 | tr -d '[:space:]')
ifeq ($(INTERNAL_NAME),)
INTERNAL_NAME := $(PROJECT_NAME)
endif
AGENT_COMPONENT_COUNT := $(shell awk '$$0 == "### Product scope & non-goals" { in_product=1; next } in_product && /^### / { in_product=0 } in_product && $$0 == "Component: agent" { count++ } END { print count+0 }' "$(CURDIR)/IDEA.md" 2>/dev/null)
ifneq ($(filter-out 0 1,$(AGENT_COMPONENT_COUNT)),)
$(error IDEA.md must declare Component: agent at most once under Product scope & non-goals)
endif
AGENT_ENABLED := $(AGENT_COMPONENT_COUNT)
ifeq ($(AGENT_ENABLED),1)
ifeq ($(wildcard $(CURDIR)/src/agent),)
$(error IDEA.md enables Component: agent but src/agent/ is missing)
endif
endif

TMP_ROOT ?= $(if $(TMPDIR),$(TMPDIR),$(HOME)/.local/tmp)
PROJECT_TMP_DIR := $(TMP_ROOT)/$(PROJECT_ORG)/$(INTERNAL_NAME)
GO_CACHE ?= $(PROJECT_TMP_DIR)/go/mod
GO_BUILD ?= $(PROJECT_TMP_DIR)/go/build
GO_TMP ?= $(PROJECT_TMP_DIR)/go/tmp
STATICCHECK_CACHE ?= $(PROJECT_TMP_DIR)/staticcheck
BIN_DIR ?= $(PROJECT_TMP_DIR)/go/bin
RELEASE_DIR ?= $(PROJECT_TMP_DIR)/go/release
RUN_DIR_ROOT := $(PROJECT_TMP_DIR)/runs
TEST_RUN_NAME := $(PROJECT_NAME)-$(shell openssl rand -hex 4)

# VERSION is a user override, then release.txt, then the devel commit id.
VERSION ?= $(shell version=; [ -r release.txt ] && version=$$(tr -d '[:space:]' < release.txt); if [ -n "$$version" ]; then echo "$$version"; else git rev-parse --short=7 HEAD 2>/dev/null || echo devel; fi)
BUILD_EPOCH := $(shell date -u +%s)
BUILD_DATE := $(shell date -u -d @$(BUILD_EPOCH) +"%Y-%m-%dT%H:%M:%SZ")
COMMIT_ID := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
OFFICIAL_SITE := $(shell [ -f site.txt ] && cat site.txt || echo "$${OFFICIAL_SITE:-}")

LDFLAGS := -s -w -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_LDFLAGS := -X 'main.Version=$(VERSION)' -X 'main.CommitID=$(COMMIT_ID)' -X 'main.BuildEpoch=$(BUILD_EPOCH)' -X 'main.OfficialSite=$(OFFICIAL_SITE)'
DEBUG_GCFLAGS := all=-N -l
PLATFORMS ?= linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64 freebsd/amd64 freebsd/arm64
DOCKER_MEM ?= 8g
DOCKER_CPUS ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT ?= 3600
GO_TEST_TIMEOUT ?= 45m
CASSPEED_TEST_GEOIP_UPSTREAM ?= 0
REGISTRY ?= ghcr.io/$(PROJECT_ORG)/$(PROJECT_NAME)

# Keep Go work in one bounded container with shared project-scoped caches.
GO_DOCKER_RUN := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--entrypoint= \
	--name $(PROJECT_NAME)-$(shell openssl rand -hex 4) \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v "$(PWD):/app" -v "$(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR)" \
	-v "$(GO_CACHE):/usr/local/share/go/pkg/mod" -v "$(GO_BUILD):/usr/local/share/go/cache" -w /app \
	-e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false -e "GOTMPDIR=$(GO_TMP)" \
	-e "PROJECT_TMP_DIR=$(PROJECT_TMP_DIR)" \
	-e GOMODCACHE=/usr/local/share/go/pkg/mod -e GOCACHE=/usr/local/share/go/cache
GO_DOCKER := $(GO_DOCKER_RUN) casjaysdev/go:latest

.DEFAULT_GOAL := help
.PHONY: build release docker test clean help

build: clean
	@mkdir -p "$(BIN_DIR)" "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)" "$(PROJECT_TMP_DIR)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(DEBUG_LDFLAGS)" -e BUILD_GCFLAGS="$(DEBUG_GCFLAGS)" casjaysdev/go:latest sh -ec '\
		go run ./src/apigen -check; \
		go mod download; \
		GOOS=$$(go env GOOS) GOARCH=$$(go env GOARCH) go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)" ./src; \
		if [ -d src/client ]; then go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)-cli" ./src/client; fi; \
		if [ "$(AGENT_ENABLED)" = 1 ] && [ -d src/agent ]; then go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)-agent" ./src/agent; fi; \
		for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; [ "$$OS" != windows ] || EXT=.exe; \
		GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT" ./src; \
		if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT" ./src/client; fi; \
		if [ "$(AGENT_ENABLED)" = 1 ] && [ -d src/agent ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -gcflags "$$BUILD_GCFLAGS" -ldflags "$$BUILD_LDFLAGS" -o "$(BIN_DIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT" ./src/agent; fi; done'
	@echo "Debug build complete: $(BIN_DIR)/"

release:
	@mkdir -p "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)" "$(PROJECT_TMP_DIR)"
	@if [ -d "$(RELEASE_DIR)" ]; then rm -r -- "$(RELEASE_DIR)"; fi
	@mkdir -p "$(RELEASE_DIR)"
	@$(GO_DOCKER_RUN) -e BUILD_LDFLAGS="$(LDFLAGS)" -e BUILD_DATE="$(BUILD_DATE)" casjaysdev/go:latest sh -ec '\
		go run ./src/apigen -check; \
		go mod download; \
		for platform in $(PLATFORMS); do OS=$${platform%/*}; ARCH=$${platform#*/}; EXT=""; [ "$$OS" != windows ] || EXT=.exe; \
		GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELEASE_DIR)/$(PROJECT_NAME)-$$OS-$$ARCH$$EXT" ./src; \
		if [ -d src/client ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELEASE_DIR)/$(PROJECT_NAME)-cli-$$OS-$$ARCH$$EXT" ./src/client; fi; \
		if [ "$(AGENT_ENABLED)" = 1 ] && [ -d src/agent ]; then GOOS=$$OS GOARCH=$$ARCH go build -buildvcs=false -trimpath -ldflags "$$BUILD_LDFLAGS" -o "$(RELEASE_DIR)/$(PROJECT_NAME)-agent-$$OS-$$ARCH$$EXT" ./src/agent; fi; done; \
		printf "%s\\n" "$(VERSION)" > "$(RELEASE_DIR)/version.txt"; \
		cd /app; tar --exclude=.git --exclude="*.tar.gz" -czf "$(RELEASE_DIR)/$(PROJECT_NAME)-$(VERSION)-source.tar.gz" .; \
		cd "$(RELEASE_DIR)"; find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | sort -z | xargs -0 sha256sum > sha256.txt; \
		find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -print0 | sort -z | xargs -0 sha512sum > sha512.txt'
	@echo "Release build complete: $(RELEASE_DIR)/"

docker:
	@docker buildx version >/dev/null 2>&1 || { echo "ERROR: Docker Buildx is required" >&2; exit 69; }
	@docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
	@docker buildx build -f docker/Dockerfile --load \
		--build-arg VERSION="$(VERSION)" --build-arg BUILD_DATE="$(BUILD_DATE)" \
		--build-arg BUILD_EPOCH="$(BUILD_EPOCH)" --build-arg COMMIT_ID="$(COMMIT_ID)" \
		--build-arg OFFICIAL_SITE="$(OFFICIAL_SITE)" \
		-t $(REGISTRY):$(VERSION) -t $(REGISTRY):latest .
	@tests/docker-image-contract.sh $(REGISTRY):latest

test:
	@mkdir -p "$(GO_CACHE)" "$(GO_BUILD)" "$(GO_TMP)" "$(STATICCHECK_CACHE)" "$(RUN_DIR_ROOT)"
	@trap 'TEST_RUN_NAME="$(TEST_RUN_NAME)" docker compose -f "$(PWD)/docker/docker-compose.remote-test.yml" down --remove-orphans >/dev/null' EXIT; \
		TEST_RUN_NAME="$(TEST_RUN_NAME)" docker compose -f "$(PWD)/docker/docker-compose.remote-test.yml" up -d --wait --wait-timeout 240 && \
		test_postgres_ip=$$(docker inspect --format '{{with index .NetworkSettings.Networks "$(TEST_RUN_NAME)"}}{{.IPAddress}}{{end}}' "$(TEST_RUN_NAME)-postgres") && \
		test_mysql_ip=$$(docker inspect --format '{{with index .NetworkSettings.Networks "$(TEST_RUN_NAME)"}}{{.IPAddress}}{{end}}' "$(TEST_RUN_NAME)-mysql") && \
		test_mssql_ip=$$(docker inspect --format '{{with index .NetworkSettings.Networks "$(TEST_RUN_NAME)"}}{{.IPAddress}}{{end}}' "$(TEST_RUN_NAME)-mssql") && \
		test -n "$$test_postgres_ip" && test -n "$$test_mysql_ip" && test -n "$$test_mssql_ip" && \
		$(GO_DOCKER_RUN) --network "$(TEST_RUN_NAME)" -e GOMEMLIMIT=4GiB -e CASSPEED_REMOTE_DB_INTEGRATION=1 -e "CASSPEED_TEST_POSTGRES_HOST=$$test_postgres_ip" -e "CASSPEED_TEST_MYSQL_HOST=$$test_mysql_ip" -e "CASSPEED_TEST_MSSQL_HOST=$$test_mssql_ip" -e CASSPEED_TEST_GEOIP_UPSTREAM=$(CASSPEED_TEST_GEOIP_UPSTREAM) casjaysdev/go:latest sh -ec '\
		echo "Checking generated API snapshots"; go run ./src/apigen -check; \
		echo "Downloading Go modules"; go mod download; \
		echo "Running go vet"; go vet ./...; \
		echo "Running Staticcheck"; XDG_CACHE_HOME="$(STATICCHECK_CACHE)" staticcheck ./...; \
		echo "Running govulncheck"; govulncheck ./...; \
		if ls tests/*.sh >/dev/null 2>&1; then echo "Checking shell scripts"; shellcheck tests/*.sh; shfmt -d -i 2 -ci tests/*.sh; fi; \
		COVDIR=$$(mktemp -d "$(RUN_DIR_ROOT)/$(INTERNAL_NAME)-XXXXXX"); trap '\''rm -r -- "$$COVDIR"'\'' EXIT; \
		mkdir -p "$$COVDIR/data"; TMPDIR="$$COVDIR"; export TMPDIR; \
		if go test -timeout=$(GO_TEST_TIMEOUT) -v -cover ./... -args -test.gocoverdir="$$COVDIR/data" >"$$COVDIR/test.log" 2>&1; then \
			tail -n 40 "$$COVDIR/test.log"; \
		else \
			grep -n -B 20 -A 8 -E -- "^--- FAIL:|^FAIL[[:space:]]|^panic:" "$$COVDIR/test.log" || true; \
			tail -n 40 "$$COVDIR/test.log"; \
			exit 1; \
		fi; \
		go tool covdata textfmt -i="$$COVDIR/data" -o="$$COVDIR/coverage.out"; \
		COVERAGE=$$(go tool cover -func="$$COVDIR/coverage.out" | awk "/^total:/ {gsub(\"%\", \"\", \$$3); print \$$3}"); \
		echo "Coverage: $$COVERAGE%"; \
		if ! awk -v coverage="$$COVERAGE" "BEGIN { exit !(coverage >= 60) }"; then \
			echo "Coverage is below 60%; functions below 50%:"; \
			go tool cover -func="$$COVDIR/coverage.out" | awk "$$3 ~ /^[0-9.]+%$$/ { value = $$3; gsub("%", "", value); if (value + 0 < 50) print value "%", $$1, $$2 }" | sort -nk1 | head -n 80; \
			exit 1; \
		fi'
	@BIN_DIR="$(BIN_DIR)" ./tests/run_tests.sh

clean:
	@if [ -d "$(BIN_DIR)" ]; then rm -r -- "$(BIN_DIR)"; fi
	@if [ -d "$(RELEASE_DIR)" ]; then rm -r -- "$(RELEASE_DIR)"; fi

help:
	@echo "Targets:"
	@echo "  build    Debug binaries for all platforms in $(BIN_DIR)/"
	@echo "  release  Production binaries, source archive, and checksums in $(RELEASE_DIR)/"
	@echo "  docker   Build and check the host-platform container image"
	@echo "  test     Run static checks, unit tests, coverage, and the Docker smoke suite"
	@echo "  clean    Remove only generated binaries and releases under $(PROJECT_TMP_DIR)/"
	@echo "  help     List the available targets"
