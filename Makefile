.PHONY: tools check lint test secrets hooks

tools:
	python3 tools/bootstrap-tools.py

check:
	sh tools/check-repo.sh

lint:
	.tools/bin/shellcheck tools/check-repo.sh tools/bsd-foundation-smoke.sh tools/bsd-native-prepare.sh tools/go.sh tools/bootstrap-go-tools.sh tools/go-quality.sh tools/go-checks.sh .githooks/commit-msg .githooks/pre-commit
	.tools/bin/actionlint

test:
	.tools/venv/bin/python3 -m unittest discover -s tools/tests -v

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
	sh tools/go-quality.sh

go-focused:
	python3 tools/go-focused.py $(if $(FILES),--files $(FILES))

go-build:
	sh tools/go.sh build -trimpath -o bin/bsdcloud-dev ./cmd/bsdcloud-dev
