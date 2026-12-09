PROJECT_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))

.PHONY: install-dev-deps
install-dev-deps:
	@set -eu; \
	tmp_dir=$$(mktemp -d); \
	trap 'rm -rf "$$tmp_dir"' EXIT; \
	trap 'exit 1' HUP INT TERM; \
	curl -fLsS https://astral.sh/ruff/install.sh -o "$$tmp_dir/ruff-install.sh"; \
	RUFF_INSTALL_DIR="$(PROJECT_ROOT)/bin" \
	RUFF_UNMANAGED_INSTALL="$(PROJECT_ROOT)/bin" \
	TMPDIR="$$tmp_dir" sh "$$tmp_dir/ruff-install.sh"

.PHONY: lint
lint:
	@if [ ! -x "$(PROJECT_ROOT)/bin/ruff" ]; then \
		printf '%s\n' "Ruff is missing; run 'make install-dev-deps' first." >&2; \
		exit 1; \
	fi
	@cd "$(PROJECT_ROOT)" && "$(PROJECT_ROOT)/bin/ruff" check .

.PHONY: format
format:
	@if [ ! -x "$(PROJECT_ROOT)/bin/ruff" ]; then \
		printf '%s\n' "Ruff is missing; run 'make install-dev-deps' first." >&2; \
		exit 1; \
	fi
	@cd "$(PROJECT_ROOT)" && "$(PROJECT_ROOT)/bin/ruff" format .

.PHONY: test
test:
	@cd "$(PROJECT_ROOT)" && "$(PROJECT_ROOT)/tests/linux-agent-profile.sh" --disposable-ubuntu-26.04
