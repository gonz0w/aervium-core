.PHONY: tools check lint test secrets hooks

tools:
	python3 tools/bootstrap-tools.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/bsd-foundation-smoke.sh tools/go.sh tools/bootstrap-go-tools.sh tools/go-quality.sh tools/go-checks.sh .githooks/commit-msg .githooks/pre-commit
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/bsd-smoke.yml .github/workflows/dependency-review.yml .github/workflows/repository.yml

test:
	python3 -B ../tools/run_retained.py conformance-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

hooks:
	@echo "Install the combined repository hooks from its root: make -C .. hooks" >&2
	@exit 1

.PHONY: go-toolchain go-tools go-quality go-focused go-build

go-toolchain:
	python3 tools/bootstrap-go.py

go-tools: go-toolchain
	sh tools/bootstrap-go-tools.sh

go-quality:
	python3 -B ../tools/run_retained.py conformance-go-quality -- sh tools/go-quality.sh

go-focused:
	python3 -B ../tools/run_retained.py conformance-go-focused -- python3 tools/go-focused.py $(if $(FILES),--files $(FILES))

go-build:
	sh tools/go.sh build -trimpath -o bin/identity-probe ./cmd/identity-probe
	sh tools/go.sh build -trimpath -o bin/reset-probe ./cmd/reset-probe
	sh tools/go.sh build -trimpath -o bin/isolation-probe ./cmd/isolation-probe
	sh tools/go.sh build -trimpath -o bin/recovery-probe ./cmd/recovery-probe
	sh tools/go.sh build -trimpath -o bin/startup-probe ./cmd/startup-probe
	sh tools/go.sh build -trimpath -o bin/upgrade-probe ./cmd/upgrade-probe
	sh tools/go.sh build -trimpath -o bin/performance-probe ./cmd/performance-probe
