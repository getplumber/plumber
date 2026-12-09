.PHONY: test-integration test-integration-v0 test-integration-v1 golden-diff default-config-diff test-e2e test-e2e-github test-e2e-gitlab test-e2e-v1-github test-e2e-v1-gitlab test-rego lint lint-go lint-rego

# Run from the repository root with `make -C v1 <target>`.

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

# docs/golden-local-diff.md: how each golden of test/v1/local differs from its
# namesake in test/v0/local. Run it after changing a golden of either suite;
# CI fails when the committed file is out of date. A changed or new v1 golden
# needs a note in internal/tools/goldendiff/notes.go. Deleted at the switch
# (step 15 of docs/project-structure.md), with test/v0 and the tool.
golden-diff:
	go run ./internal/tools/goldendiff

# docs/default-config-diff.md: how v1's default configuration
# (config.Default(), in Go in pkg/config) differs from the old CLI's
# (defaultConfig/.plumber.yaml). Run it after changing either default; the
# unit tests fail when the committed file is out of date. A changed or new
# entry needs a note in internal/tools/defaultdiff/notes.go. Deleted at the
# switch, with the tool.
default-config-diff:
	go run ./internal/tools/defaultdiff

# e2e suites, run against the plumber-cli-e2e fixture repository of each
# provider: test/v0/e2e runs the old CLI, test/v1/e2e the rewrite on the
# controls rewritten so far. They need an exported token: GITHUB_TOKEN (or
# GH_TOKEN) for the GitHub tests, GITLAB_TOKEN for the GitLab ones, and fail
# without it. The settings rows of test/v0/e2e also need the token to read the
# fixture's protection and settings (AGENTS.md, "e2e rows"). test-e2e runs both
# providers. Run one test with
# `go test -tags cli,e2e -run TestGitHubIssue102 ./test/v0/e2e`. The rows run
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

# The Rego policies of internal/policy/policies (docs/project-structure.md,
# "Policies"). test-rego and lint-rego run the opa and regal on PATH: install
# them with `brew install opa regal`. CI installs the versions
# .github/workflows/v1.yml pins, with opa at the version of the OPA library
# go.mod requires, so CI tests on the evaluator the CLI embeds.
POLICIES := internal/policy/policies
# The minimum coverage of `opa test`, in percent.
REGO_COVERAGE := 100

# The Rego tests (`opa test`). The target fails when a test fails or the
# coverage is below REGO_COVERAGE.
test-rego:
	opa test $(POLICIES)
	opa test --coverage --threshold $(REGO_COVERAGE) $(POLICIES) > /dev/null

# golangci-lint v2.15.0 with v1's config. CI runs the same version and arguments
# through golangci-lint-action (.github/workflows/v1.yml); keep them in sync.
# lint also checks the Rego: Regal, opa fmt (it fails on a file to format) and
# opa check --strict.
lint: lint-go lint-rego

lint-go:
	golangci-lint run -c .golangci.yml ./...

lint-rego:
	regal lint $(POLICIES)
	@files="$$(opa fmt --list $(POLICIES))"; \
		if [ -n "$$files" ]; then echo "opa fmt would change:"; echo "$$files"; exit 1; fi
	opa check --strict $(POLICIES)
