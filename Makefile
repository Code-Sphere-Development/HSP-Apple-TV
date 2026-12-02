# HSP-Apple-TV: Build, Test, Check und Paketierung
SMARTHOME ?= smarthome
PLATFORMS ?= linux/amd64 linux/arm64
# From plugin.yaml, only if it is a semantic version: the value ends up in
# file names and shell commands.
VERSION   := $(shell awk '/^version:/ { if ($$2 ~ /^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$$/) print $$2; exit }' plugin/plugin.yaml)
ifeq ($(VERSION),)
$(error no valid semantic version in plugin/plugin.yaml)
endif

.PHONY: build test check package clean

build:
	CGO_ENABLED=0 go build -trimpath -o plugin/plugin-appletv .

test:
	go test ./...

check: build
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	"$(SMARTHOME)" market pack plugin --type plugin --out "$$tmp/p.tar.gz"

package:
	rm -rf dist && mkdir -p dist
	@set -e; trap 'rm -rf "$$stage"' EXIT; for p in $(PLATFORMS); do \
		os=$${p%/*}; arch=$${p#*/}; \
		stage=$$(mktemp -d); \
		cp -R plugin "$$stage/plugin"; rm -f "$$stage/plugin/plugin-appletv"; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -o "$$stage/plugin/plugin-appletv" .; \
		"$(SMARTHOME)" market pack "$$stage/plugin" --type plugin --out "dist/appletv-$(VERSION)-$$os-$$arch.tar.gz"; \
		rm -rf "$$stage"; \
	done

clean:
	rm -rf dist plugin/plugin-appletv
