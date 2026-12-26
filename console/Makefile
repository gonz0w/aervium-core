.PHONY: tools check lint test secrets hooks go-toolchain go-check go-race go-fuzz

tools:
	python3 tools/bootstrap-tools.py
	python3 tools/bootstrap-go.py

go-toolchain:
	python3 tools/bootstrap-go.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/bsd-foundation-smoke.sh tools/go.sh .githooks/commit-msg .githooks/pre-commit
	PATH="$(CURDIR)/.tools/bin:$$PATH" .tools/bin/actionlint -config-file .github/actionlint.yaml .github/workflows/bsd-smoke.yml .github/workflows/dependency-review.yml .github/workflows/repository.yml

test:
	python3 -B ../tools/run_retained.py console-tools -- .tools/venv/bin/python3 -m unittest discover -s tools/tests -v
	$(MAKE) go-check

go-check:
	@test -z "$$(.tools/go/bin/gofmt -l cmd internal)"
	sh tools/go.sh vet ./...
	python3 -B ../tools/run_retained.py console-go-unit -- sh tools/go.sh test -count=1 -timeout=60s ./...

go-race:
	python3 -B ../tools/run_retained.py console-go-race -- sh tools/go.sh test -race -count=1 -timeout=90s ./...

go-fuzz:
	python3 -B ../tools/run_retained.py console-go-FuzzIdentityEnvelope -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz '^FuzzIdentityEnvelope$$' -fuzztime=10s -parallel=2 -timeout=30s
	python3 -B ../tools/run_retained.py console-go-FuzzUserEnvelope -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz '^FuzzUserEnvelope$$' -fuzztime=10s -parallel=2 -timeout=30s
	python3 -B ../tools/run_retained.py console-go-FuzzRoleEnvelope -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz '^FuzzRoleEnvelope$$' -fuzztime=10s -parallel=2 -timeout=30s
	python3 -B ../tools/run_retained.py console-go-FuzzUserListEnvelope -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz '^FuzzUserListEnvelope$$' -fuzztime=10s -parallel=2 -timeout=30s
	python3 -B ../tools/run_retained.py console-go-FuzzRoleListEnvelope -- sh tools/go.sh test ./internal/console -run '^$$' -fuzz '^FuzzRoleListEnvelope$$' -fuzztime=10s -parallel=2 -timeout=30s

secrets:
	.tools/bin/gitleaks dir --redact --no-banner --config .gitleaks.toml .

hooks:
	@echo "Install the combined repository hooks from its root: make -C .. hooks" >&2
	@exit 1
