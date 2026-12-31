.PHONY: test versions check-version-golangci-lint check-version-regal check-version-opa test-integration test-integration-v0 test-integration-v1 test-e2e test-e2e-github test-e2e-gitlab test-e2e-v1-github test-e2e-v1-gitlab test-corpus test-corpus-github test-corpus-gitlab test-corpus-v1 test-rego lint lint-go lint-rego

# Run from the repository root with `make -C v1 <target>`.

# The tools CI installs. .github/workflows/v1.yml reads them with `make versions`.
# opa has the version of the OPA library in go.mod, so CI tests the policies on
# the evaluator the CLI embeds.
GOLANGCI_LINT_VERSION := 2.15.0
REGAL_VERSION := 0.43.0
OPA_VERSION := $(shell sed -n 's|.*github.com/open-policy-agent/opa v||p' ../go.mod)

versions:
	@echo "golangci-lint=$(GOLANGCI_LINT_VERSION)"
	@echo "regal=$(REGAL_VERSION)"
	@echo "opa=$(OPA_VERSION)"

# Warns when a tool on PATH has another version than in CI, which can then
# report something else.
check-version-golangci-lint: WANT := $(GOLANGCI_LINT_VERSION)
check-version-regal: WANT := $(REGAL_VERSION)
check-version-opa: WANT := $(OPA_VERSION)

check-version-golangci-lint check-version-regal check-version-opa: check-version-%:
	@found="$$($* version 2>/dev/null | sed -nE '1s/^[^0-9]*([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')"; \
		[ "$$found" = "$(WANT)" ] || echo "warning: $* is $${found:-missing or unknown} here and $(WANT) in CI" >&2

# The unit tests and the score cases, with the race detector: the analyzers
# read a provider from several goroutines. Then the tests of the e2e and corpus
# code itself, which need no token.
test:
	go test -race ./...
	go test -tags cli,e2e -run '^TestGolden' ./test/v1/e2e
	go test -tags cli,corpus -skip 'Corpus$$' ./test/corpus

# Local suites, every input that makes no backend request: test/v0/local runs
# the old CLI, test/v1/local the rewrite. No token, no network. A missing
# golden file fails its row. test/v0/e2e has the e2e build tag, so it doesn't
# run here. test-integration runs both in one go test call, so they build
# and run in parallel; CI runs each in its own job.
test-integration:
	go test -tags cli -count=1 ./test/v0/local ./test/v1/local

test-integration-v0:
	go test -tags cli -count=1 ./test/v0/local

test-integration-v1:
	go test -tags cli -count=1 ./test/v1/local

# e2e suites, run against the plumber-cli-e2e fixture repository of each
# provider: test/v0/e2e runs the old CLI, test/v1/e2e the rewrite on the
# controls rewritten so far. They need an exported token: GITHUB_TOKEN (or
# GH_TOKEN) for the GitHub tests, GITLAB_TOKEN for the GitLab ones, and fail
# without it. The settings rows of test/v0/e2e also need the token to read the
# fixture's protection and settings (test/README.md). test-e2e runs both
# providers. Run one test with
# `go test -tags cli,e2e -count=1 -run TestGitHubIssue102 ./test/v0/e2e`. The rows run
# one at a time, and -p 1 keeps the two packages from running at once: two
# analyses at the same time get throttled. A throttled row waits up to 3
# minutes, so each provider gets 30 minutes instead of go test's default 10,
# and test-e2e 60. The test-e2e-v1-* targets run the rewrite's rows alone.
E2E := go test -tags cli,e2e -count=1 -p 1

test-e2e:
	$(E2E) -timeout 60m ./test/v0/e2e ./test/v1/e2e

test-e2e-github:
	$(E2E) -timeout 30m -run '^TestGitHub' ./test/v0/e2e ./test/v1/e2e

test-e2e-gitlab:
	$(E2E) -timeout 30m -run '^TestGitLab' ./test/v0/e2e ./test/v1/e2e

test-e2e-v1-github:
	$(E2E) -timeout 30m -run '^TestGitHub' ./test/v1/e2e

test-e2e-v1-gitlab:
	$(E2E) -timeout 30m -run '^TestGitLab' ./test/v1/e2e

# Reference harness (docs/project-structure.md, "Reference repositories"):
# test/corpus analyzes each reference project with two binaries and compares
# their findings, the old CLI's and v1's. It needs both tokens, the GitLab one
# with the Maintainer role on getplumber/examples/corpus, and runs by hand only,
# never on a PR.
# A row runs both binaries one after the other, so a provider gets 60 minutes.
# A slow row, gitlab-org/gitlab at about 8 minutes for the old CLI, is skipped
# until the end of the refactoring. PLUMBER_CORPUS_SLOW=1 runs it.
# test-corpus also runs the rows that only v1 analyzes. test-corpus-v1 runs them
# alone, and the targets of one provider leave them out.
CORPUS := go test -tags cli,corpus -count=1 -p 1 -v

test-corpus:
	$(CORPUS) -timeout 120m ./test/corpus

test-corpus-github:
	$(CORPUS) -timeout 60m -run '^TestGitHubCorpus' ./test/corpus

test-corpus-gitlab:
	$(CORPUS) -timeout 60m -run '^TestGitLabCorpus' ./test/corpus

test-corpus-v1:
	$(CORPUS) -timeout 30m -run 'V1Corpus$$' ./test/corpus

# The Rego policies of internal/policy/policies (docs/architecture.md,
# "Policies"). test-rego and lint-rego run the opa and regal on PATH: install
# them with `brew install opa regal`.
POLICIES := internal/policy/policies
# Our own Regal rules.
LINT_RULES := lint/regal
# The minimum coverage of `opa test`, in percent.
REGO_COVERAGE := 100

# The Rego tests (`opa test`). The target fails when a test fails or the
# coverage is below REGO_COVERAGE.
test-rego: check-version-opa
	opa test --strict-builtin-errors $(POLICIES)
	opa test --strict-builtin-errors --coverage --threshold $(REGO_COVERAGE) $(POLICIES) > /dev/null

# golangci-lint with v1's config. CI reads the version above and repeats the
# arguments in .github/workflows/v1.yml: keep those in sync.
# lint also checks the Rego: Regal, opa fmt (it fails on a file to format) and
# opa check --strict. Both linters fail on a comment in the code
# (docs/decisions/0001-no-comments-in-code.md): the Go rule is lint/comments.go, the
# Rego rule lint/regal/no_comments.rego.
lint: lint-go lint-rego

lint-go: check-version-golangci-lint
	golangci-lint run -c .golangci.yml ./...

lint-rego: check-version-regal check-version-opa
	regal test $(LINT_RULES)
	regal lint --rules $(LINT_RULES) $(POLICIES)
	@files="$$(opa fmt --list $(POLICIES) $(LINT_RULES))"; \
		if [ -n "$$files" ]; then echo "opa fmt would change:"; echo "$$files"; exit 1; fi
	opa check --strict $(POLICIES)
