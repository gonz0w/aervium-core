.PHONY: tools check lint test secrets hooks schema-check recovery-check

tools:
	python3 tools/bootstrap-tools.py

schema-check:
	.tools/venv/bin/python3 -B tools/check-schema-plan.py

recovery-check:
	python3 -B tools/run_retained.py core-recovery-tools -- .tools/venv/bin/python3 -B -m unittest -v tools.tests.test_backup_manifest
	python3 -B tools/run_retained.py core-recovery-go -- sh tools/go.sh test -count=1 -v -run '^TestRecovery' ./internal/secretformat ./internal/statecontrol ./internal/recoverycheck

check:
	python3 tools/storage_guard.py tree --repo .
	python3 tools/storage_guard.py staged --repo .
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/bsd-foundation-smoke.sh tools/bsd-native-prepare.sh tools/go.sh tools/bootstrap-go-tools.sh tools/go-quality.sh tools/go-checks.sh .githooks/commit-msg .githooks/pre-commit
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/bsd-smoke.yml .github/workflows/dependency-review.yml .github/workflows/repository.yml .github/workflows/source-audit.yml

test:
	python3 -B tools/run_retained.py core-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

hooks:
	git config core.hooksPath .githooks
	@echo "Git hooks enabled for this clone"

.PHONY: go-toolchain go-tools go-quality go-focused go-build

go-toolchain:
	python3 tools/bootstrap-go.py

go-tools: go-toolchain
	sh tools/bootstrap-go-tools.sh

go-quality:
	python3 -B tools/run_retained.py core-go-quality -- sh tools/go-quality.sh

go-focused:
	python3 -B tools/run_retained.py core-go-focused -- python3 tools/go-focused.py $(if $(FILES),--files $(FILES))

go-build:
	sh tools/go.sh build -trimpath -o bin/aervium-dev ./cmd/aervium-dev

# Recipes preserve component order and stop at the first failure, including -j.
.PHONY: monorepo-source monorepo-precommit monorepo-full monorepo-source-tools monorepo-precommit-tools

monorepo-source-tools:
	@set -eu; for component in . console conformance; do \
		for tool in venv/bin/python3 bin/shellcheck bin/actionlint bin/gitleaks; do \
			test -x "$$component/.tools/$$tool" || { echo "Missing cached tool: $$component/.tools/$$tool" >&2; exit 1; }; \
		done; \
	done

monorepo-precommit-tools:
	@set -eu; for component in . console conformance; do \
		for tool in venv/bin/python3 bin/gitleaks; do \
			test -x "$$component/.tools/$$tool" || { echo "Missing cached tool: $$component/.tools/$$tool" >&2; exit 1; }; \
		done; \
	done

monorepo-source: monorepo-source-tools
	$(MAKE) check lint secrets
	$(MAKE) -C console check lint secrets
	$(MAKE) -C conformance check lint secrets

monorepo-precommit: monorepo-precommit-tools
	$(MAKE) check secrets
	$(MAKE) -C console check secrets
	$(MAKE) -C conformance check secrets

monorepo-full: monorepo-source-tools
	$(MAKE) check lint test secrets go-quality
	$(MAKE) -C console check lint test secrets
	$(MAKE) -C conformance check lint test secrets go-quality
