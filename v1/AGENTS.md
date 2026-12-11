# v1: the CLI refactoring

Instructions for AI coding agents and people working on the Plumber CLI refactoring,
tracked on the [CLI Refactoring board](https://github.com/orgs/getplumber/projects/1/views/18).

## Code style

Write current, idiomatic Go for the version in `go.mod`, and keep it readable and simple. Before you
write or change Go code, run the use-modern-go skill
([`.agents/skills/use-modern-go/SKILL.md`](../.agents/skills/use-modern-go/SKILL.md)):

```sh
sh .agents/skills/use-modern-go/scripts/run-tool.sh list --file-path <file.go>
```

Read the whole output and follow the guidelines it returns, even where nearby code uses an older
pattern. An agent that cannot load skills reads the file and runs the script.

v1 always builds with the latest Go release. The `go` directive of `go.mod` names it, and `go.mod`
has no `toolchain` line. `.github/workflows/v1.yml` reads the version with
`go-version-file: go.mod`, so `go.mod` is the only place to bump it. Until the switch (step 15 of
`docs/project-structure.md`), `go.mod` stays as `main` has it (rule 2).

For what the skill doesn't cover (naming, error messages, API shape and tests), follow
the [Google Go Style Guide](https://google.github.io/styleguide/go/guide) and its
[Style Decisions](https://google.github.io/styleguide/go/decisions) and
[Best Practices](https://google.github.io/styleguide/go/best-practices). Where the two disagree, the
skill wins: use the newer API even where nearby code doesn't, and compare errors with `errors.Is`,
which `errorlint` requires.

Go and Rego code has no comments, doc comments included, and this overrides the style guides. Name
things so they need none. Put a non-obvious decision in an ADR (`docs/adr/`), unfinished work or a
workaround in an issue, and the meaning of a `.plumber.yaml` key in `docs/config-reference.md`.
Directives (`//go:`, `//nolint:<linter> // <reason>`, `# METADATA`, `# regal ignore:`) stay.
`make -C v1 lint` fails on any other comment. Files that still have comments are listed under
"The comment ratchet" in `.golangci.yml`: the list only gets shorter, and it is empty today. After a
merge that brings comments in, run the delete-comment skill
([`.agents/skills/delete-comment/SKILL.md`](../.agents/skills/delete-comment/SKILL.md)). Read
[ADR 0001](docs/adr/0001-no-comments-in-code.md) for the reasons.

Each Go file has its unit tests in a `_test.go` next to it. Each package of v1's code (`cmd/`,
`internal/`, later `pkg/`) needs at least 80% unit-test coverage. Check it with
`go test -cover ./...` from `v1/`, which skips the black-box suites because they have the `cli`
build tag. Tests that run the binary go in `test/`.

Rego follows the [Rego style guide](https://github.com/open-policy-agent/rego-style-guide).
`regal lint` must report no violation, and policies are tested in Rego with `opa test`, never from
Go. The details are under "Policies" in [`docs/project-structure.md`](docs/project-structure.md#policies).

Run the humanizer skill ([`.agents/skills/humanizer/SKILL.md`](../.agents/skills/humanizer/SKILL.md)) on the
documentation you write: Markdown, commit messages and PR descriptions. An agent that cannot load
skills reads the file and applies it.

## Rules

1. Everything for the refactoring goes in `v1/`: code, tests, fixtures, golden files and docs.
   The CLI is rewritten under `v1/`, as `docs/project-structure.md` describes, and imports
   nothing from the packages at the repository root. The old code stays where it is until the
   last step of that rewrite deletes it. `v1/pkg/` is the API the platform backend imports; its
   rules are in the same doc.
2. Don't create, modify or delete anything outside `v1/`, except in `.agents/`, `.claude/`,
   `.github/` and `skills-lock.json`, for the wiring listed under "Wiring outside `v1/`". In those
   places, leave the files that come from `main` as they are and add new ones instead, like
   `.github/workflows/v1.yml`. The only edit allowed in a file from `main` is the
   `branches: [main]` filter on the `pull_request` trigger of its workflows. If something outside
   `v1/` needs a fix, fix it on `main` and the next sync brings it. The `scope` job of
   `.github/workflows/v1.yml` fails a PR that changes other paths. From step 1 of the rewrite
   (`docs/project-structure.md`), `go.mod` and `go.sum` are an exception for additions only: a new
   requirement and its `go.sum` lines, never a version change of a dependency `main` has, so syncs
   from `main` still merge cleanly.
3. Branch from `release/v1` and open PRs against `release/v1`, never `main`:
   `git fetch origin && git switch -c <branch> origin/release/v1`. `release/v1` stays after v1
   ships: every new feature still branches from it and targets it.
4. Until v1 ships, a maintainer merges `main` into `release/v1` by hand, through a PR:
   `git switch -c sync/main-into-release-v1 origin/release/v1 && git merge origin/main`, then `gh pr create --base release/v1`.
   `.github/workflows/v1.yml` runs the suite on that PR. A red result means a command, flag, output
   format or control changed on `main`: add or refresh the rows before merging. No test covers
   `defaultConfig/.plumber.yaml`, so look at its diff in every sync. Copy a change into the Go default
   of `v1/pkg/config` (the `default<Control>` function of the control's file, the file of the mise
   check, or `default.go`), and regenerate `docs/default-config-diff.md` (see "Comparison with the
   old CLI"). On a conflict in a
   workflow's `pull_request` trigger, keep release/v1's `branches: [main]`. Once v1 ships, the
   sync stops and goes the other way: `main` holds the released code, and a maintainer releases by
   merging `release/v1` into `main`.
5. The suite is a firewall for the refactoring, not a coverage gate: a row exists because a
   behavior is worth protecting. `test/v0` runs the old CLI, in two packages, `test/v0/local` and
   `test/v0/e2e`. `test/v1/local` and `test/v1/e2e` run the rewrite (`v1/cmd/plumber`) and
   mirror them: same file names, test names, row names and golden paths, so
   `diff -r test/v0/local test/v1/local` shows what the rewrite changes. Every file is a
   `_test.go`. Each package has its own copy of the code they share (building the binary, the
   sandbox, the text diff), because a test file can't be imported by another package. In a local
   package, each file is one command group with its own table-driven test (`TestConfig` in
   `config_test.go`, and so on). When you add or change a command, a flag, an output format or an
   exit code, add or update its row in the same PR.
6. Local rows only cover inputs that make no backend request (`version`, `--help`, `catalog`,
   `explain`, `capabilities`, `config …`, `score-compare`, `completion`, usage errors, and
   `analyze` inputs rejected before any request). They run with no token and every proxy pointed
   at a closed port, so a row that tries the network fails. The e2e tests (`test/v0/e2e` and
   `test/v1/e2e`) are one test per ISSUE code, run against the provider's fixture repository with a token, behind the `e2e`
   build tag (see "e2e rows").
7. Every row has a golden file: `test/<v0|v1>/local/testdata/golden/<Test>/<name>.yaml`, or
   `test/<v0|v1>/e2e/testdata/<provider>/golden/<Test>/<name>.yaml`. A row without one fails.
8. Run `make -C v1 lint` before you open a PR. It must report 0 issues, and it also lints the Rego
   (Regal with our rule in `lint/regal/`, `opa fmt`, `opa check --strict`). Use the golangci-lint version
   `.github/workflows/v1.yml` pins (v2.15.0). Fix what it reports. A `//nolint` names one
   linter and says why.
9. Every change belongs to an issue: one issue per change, one PR per issue. Issues live in
   `getplumber/monorepo`, on the [board](https://github.com/orgs/getplumber/projects/1/views/18)
   with the Topic "CLI Refactoring", and each one explains its work. Open one with `/open-issue`, which first checks that it is really needed.
10. After a PR merges into `release/v1`, check its issue against what merged. `Closes` does nothing
    here because `release/v1` is not the default branch, so close the issue by hand when everything
    is done. Anything missing becomes a new issue.

## External contributors

An external contributor doesn't run the local or e2e tests themselves. When their change is about
an ISSUE code, they provide a workflow example that raises it, and a maintainer turns it into a
fixture branch and a test.

## Commands

From the repository root (`v1/Makefile`):

```sh
make -C v1 test-integration     # test/v0/local and test/v1/local. Offline, no token. Run before every push.
make -C v1 test-integration-v0  # test/v0/local only (the old CLI).
make -C v1 test-integration-v1  # test/v1/local only (the rewrite).
make -C v1 test-e2e-github      # TestGitHub* of test/v0/e2e and test/v1/e2e. Needs GITHUB_TOKEN (or GH_TOKEN) exported, see "e2e rows".
make -C v1 test-e2e-gitlab      # TestGitLab* of both e2e suites. Needs GITLAB_TOKEN exported, see "e2e rows".
make -C v1 test-e2e             # both e2e suites, both tokens.
make -C v1 test-e2e-v1-github   # TestGitHub* of test/v1/e2e only (the rewrite); test-e2e-v1-gitlab for GitLab.
make -C v1 test-rego            # opa test of the policies, failing below 100% coverage. Needs opa (brew install opa).
make -C v1 docs                 # the docs bundle, in docs/dist/ (not committed). Needs usage (brew install usage).
make -C v1 lint                 # golangci-lint with v1/.golangci.yml, then Regal, opa fmt and opa check. Needs regal and opa (brew install opa regal). Run before every PR.
```

After a change that only touches one provider, run its target. Run one test with
`go test -tags cli,e2e -run TestGitHubIssue102 ./test/v0/e2e` (from `v1/`), or `./test/v1/e2e` for
the rewrite. The e2e tests fail when
their token isn't exported, even though the fixture repositories are public: plumber needs a
token to analyze a remote repository. They have the `e2e` build tag, so `test-integration` never
runs them.

`make test` (`go test ./...`) does not run these suites because their files have the `cli` build tag.

## Layout

```
v1/
  AGENTS.md, CLAUDE.md, README.md
  Makefile                       targets test-integration, test-e2e(-github|-gitlab), test-rego, docs, lint
  .gitignore                     re-includes cmd/plumber/, which the root .gitignore's `plumber` matches
  .golangci.yml                  golangci-lint v2 config for v1/ (`cli` and `e2e` build tags, depguard)
  cmd/plumber/                   main: fills the build info, runs `cli.Execute`, prints an error and exits with its code
  pkg/config/                    the .plumber.yaml model: the Go types (Config, Analyze, Capability), the
                                 built-in default in Go (default.go, Default) and Decode, which reads settings into them;
                                 control/ holds Toggle, the enabled key of every control and check; github/ and
                                 gitlab/ hold each provider's controls, one file per control with its checks and
                                 their defaults, and Default; mise/ holds the mise-en-place checks the same way,
                                 one file per check
  internal/cli/                  root command (rootCommand, as in golangci-lint); one package per command group (analyze/,
                                 which picks the provider's Analyzer, prints the report and keeps the exit code, and version/)
  internal/finding/              the finding type and its sort order
  internal/log/                  zerolog logger the root builds: level from PLUMBER_LOG_LEVEL, colored, no timestamp
  internal/output/               error.go: the exit codes and PlumberError, which carries a command's code up to main
  internal/output/json/          the JSON report
  internal/policy/               runs a list of controls on a document in one OPA evaluation of data.plumber.deny
                                 (Eval takes an Input: a Document and its Controls); control.go holds
                                 the engine's model, Control (a name and its checks) and Check (a name and a
                                 config), NewControl, which leaves out the checks that are off, and Select, which
                                 picks the --controls ones
    policies/                    embedded Rego: .regal/ config, plumber/ (the entrypoint),
                                 github/ and gitlab/ (<control>/<check>/ with its _test.rego and testdata/), lib/
                                 (shared functions)
  internal/provider/github/      the GitHub Analyzer: fetches the workflows in one GraphQL query through go-gh
                                 (client.go), reads them into the GitHub policy input and runs the controls, which
                                 controls.go maps from pkg/config/github; model/ holds the typed workflow
  internal/provider/gitlab/      the GitLab Analyzer: fetches .gitlab-ci.yml through client-go's REST services
                                 (client.go), reads it into the GitLab policy input and runs the controls, which
                                 controls.go maps from pkg/config/gitlab; model/ holds the typed CI config
  internal/provider/snapshot/    the files a provider fetched at one commit
  internal/provider/yamldoc/     YAML node helpers of the models: aliases, merge keys, nulls, problems
  lint/                          our lint rules: comments.go (Go, run by gocritic's ruleguard) and regal/ (Rego), which
                                 ban comments
  docs/
    adr/                         decision records: the reasons that aren't visible in the code
    config-reference.md          every key of .plumber.yaml
    analyze-flow.md              sequence diagrams of the rewritten analyze
    drafts/
      repository-graph.md        not adopted: a repository graph as the Rego input, and when to move to it
    default-config-diff.md       generated: how config.Default() differs from defaultConfig/.plumber.yaml
    feature-inventory.md         every command, flag, output and config key, with keep/drop decisions
    golden-local-diff.md         generated: how each golden of test/v1/local differs from test/v0/local
    golden-e2e-diff.md           generated: how each golden of test/v1/e2e differs from test/v0/e2e
    new-features.md              what v1 adds or changes compared with v0, built or planned
    project-structure.md         comparison with kubectl, helm, golangci-lint and terraform, target layout, public API,
                                 configuration, documentation, rewrite order
    superpowers/                 specs/ (designs) and plans/ (implementation plans) of a change
  test/
    v0/                          the suites of the old CLI (repository root)
      local/                     package local: every input that makes no backend request
        main_test.go             package doc, TestMain (builds the old CLI)
        run_test.go              row type `cliCase`, runCase
        sandbox_test.go          sandbox: work dir, home, env (offline), runPlumber, normalize, newGolden
        golden_test.go           golden struct (stdout, stderr, files), readGolden, cmp
        root_test.go             TestRoot: help, version, catalog, capabilities, unknown command or flag
        analyze_test.go          TestAnalyze: analyze inputs rejected before any request
        completion_test.go       TestCompletion
        config_test.go           TestConfig
        explain_test.go          TestExplain
        score_compare_test.go    TestScoreCompare
        help_test.go             TestHelpFlag: one --help row per command
        testdata/
          inputs/                files copied into a row's work dir (configs, analyze reports)
          golden/                one folder per test, one <row>.yaml per row (struct `golden`)
      e2e/                       package e2e: one test per ISSUE code; every file has the `e2e` tag
        main_test.go             package doc, TestMain, githubTarget and gitlabTarget
        run_test.go              row type `e2eCase`, runE2E, token
        sandbox_test.go          sandbox (a copy of local's, online: the token, no proxies)
        golden_test.go           golden struct (command, exit, report), readGolden, readReport, cmp
        retry_test.go            reruns a throttled call
        github_test.go           TestGitHubIssue<number>: one test per code, one row per configuration
        gitlab_test.go           TestGitLabIssue<number>: the same on GitLab
        testdata/
          github/inputs/         configs of the GitHub rows
          github/golden/         one folder per test, one <row>.yaml per row
          gitlab/inputs/  gitlab/golden/
    v1/
      local/                     package local of the rewrite (v1/cmd/plumber): the files, tests, rows and
                                 golden paths of v0/local for the commands rewritten so far
      e2e/                       package e2e of the rewrite: the files, tests, rows and golden paths of
                                 v0/e2e for the controls rewritten so far
```

## Adding a case

- Add a row to the table of the command's file in `test/v1/local` (the rewrite) or
  `test/v0/local` (the old CLI), and put input files in its `testdata/inputs/`. A new command
  group gets its own `<group>_test.go`.
- A new command also gets a `--help` row in `help_test.go`, so a flag lost later shows in a golden
  diff.
- A command rewritten under `v1/` gets its rows in `test/v1/local`, with the file, test, row and
  golden names it has in `test/v0/local`, so the two compare file by file. `test/v0` keeps its
  rows until the switch, and a sync from `main` refreshes its goldens.
- Add its golden file, `testdata/golden/<Test>/<name>.yaml` in the same package.
- When a golden of any suite changes, the golden documents are out of date (next section). Say in the
  PR why each v1 golden that differs from v0, or has no v0 namesake, does.
- When you remove a row, delete its golden file: nothing else reports it.
- An ISSUE code that a provider must raise is an e2e row (next section). Inputs that need a
  platform or CI OIDC have no row yet.

## Comparison with the old CLI

Three generated documents compare v1 with the old CLI, with a note on each difference:
`docs/golden-local-diff.md` and `docs/golden-e2e-diff.md` for the golden files, and
`docs/default-config-diff.md` for the default configuration. A maintainer regenerates them with a tool
that isn't in this repository, and commits the result. No test checks that they are up to date. Don't
edit them by hand: say in the PR why the golden or the default changed, and the maintainer writes
the note from that.

## e2e rows

The e2e tests check the ISSUE codes on real providers. A row runs
`plumber analyze <fixture repo> --branch issue-<number> --controls <control> -o report.json`
against `getplumber-examples/plumber-cli-e2e` (GitHub) or `getplumber/examples/plumber-cli-e2e`
(GitLab). It covers a code that its fixture raises from its own files and settings. It runs one
control, and on v1 all of its checks that are on, so a fixture that breaks two checks of a control shows
both. It fetches nothing from another repository: no remote action, reusable workflow, include
or component. A GitHub row costs about 7 API requests.

The fixtures are the `issue-<number>` branches of the fixture repositories, and the project
doesn't keep a copy: edit a branch there, then refresh its golden files.

Both providers have the same shape, in `test/v0/e2e` and `test/v1/e2e`:

- Each code has its own test, `TestGitHubIssue<number>` in `github_test.go` or
  `TestGitLabIssue<number>` in `gitlab_test.go`. Its table has one `e2eCase` row per
  configuration, as in `test/v0/local`: `default` with no config, otherwise named after the config in
  `testdata/<provider>/inputs/`. Each row runs through `runE2E`.
- A row is compared on its report, not on its terminal output, because the text shows some
  findings (102, 103, 204, 207, 209, 411) only as attack paths, with no code. The golden file,
  `testdata/<provider>/golden/<Test>/<row>.yaml`, has `command`, `exit` and `report`: the row's
  `report.json` with its keys sorted, normalized, and without `plumberConfig` (the config dump,
  the same in every row).
- To add a code: create its `issue-<number>` branch on the fixture repository, with a comment that
  names the code, add its test to the provider's file, and write the golden file from a run you
  have read.
- A control rewritten under `v1/` gets its rows in `test/v1/e2e`, with the test, row and golden
  names they have in `test/v0/e2e`. A row passes only the flags the rewrite has so far (no
  `--config` before step 7), and its golden differs from v0's: the rewrite's report holds only the
  findings. `docs/golden-e2e-diff.md` has a note on each difference. The
  rewrite reads the fixture in about one GraphQL query per row on GitHub and three REST calls on
  GitLab, so its rows need read access and nothing more.
- Rows 501 and 505 (both providers) and 503, 506 and 601 (GitLab) also read the fixture projects'
  settings. Keep `main` protected without code owner approval on both. On GitLab, keep merge
  commits, let committers approve and link no security policy project.
  Reading those settings takes more than a read-only token: on GitHub, Administration read on the
  fixture repository (admin access for a classic token); on GitLab, the `read_api` scope and the
  Maintainer role on the fixture project. With less, these rows run but report the settings as
  unknown, and their goldens differ.
- The e2e tests run one at a time, never in parallel: gitlab.com throttles (429) as soon as two
  analyses run at once. The make targets pass `-p 1`, so `test/v0/e2e` and `test/v1/e2e` don't run
  at the same time either. In CI, a concurrency group per provider keeps one run active at a time.
  GitHub keeps one more waiting and cancels the others: rerun a cancelled e2e job by hand.
  The CLI retries a throttled GitLab request itself (`gitlab/retry.go`), and the runner reruns a
  row up to 3 times, a minute apart, when the CLI runs out of retries or GitHub's secondary rate
  limit stops it. A run that wrote its report and exited 0 or 1 is never rerun. GitHub's hourly
  API limit fails the row at once: waiting a minute wouldn't help. A whole GitHub run takes about
  120 API requests. The provider targets allow 30 minutes each, `test-e2e` 60 minutes for both.

### ISSUE codes the e2e suite doesn't test

Some of these could get a row later:

| Why | Codes |
|---|---|
| Benched in `configuration/registry.go`: the control never runs | GitHub 208, 210-215, 303, 305, 306, 308, 418-422, 704, 706, 708, 709, 711, 712, 901-905 |
| Needs a remote action (its metadata, source or upstream refs), often `actions/checkout` | GitHub 307, 310, 402, 701, 702, 703, 705, 707, 713, 716, 802, 804 |
| Needs a remote include, component or template | GitLab 402, 403, 404, 406, 409, 414 |
| Needs a CI/CD variable on the fixture project | GitLab 201, 202 |
| Needs GitLab Premium approval rules | GitLab 502, 504 |
| Never raised on GitHub: the GitHub parser doesn't fill `job.Services` (a CLI bug, fix it on `main`) | GitHub 412, 413 |

Also missing:

- CI runs `test/v1/e2e` only. `test/v0/e2e` has no job: after a sync from `main` that can affect a
  provider, run its target locally (`make -C v1 test-e2e-github` or `test-e2e-gitlab`).
- The daily run that monorepo#651 asks for. GitHub runs scheduled workflows on the default branch
  only, so `v1.yml` can't schedule it on `release/v1`.

## Wiring outside `v1/`

- `.github/workflows/v1.yml`: the only CI of `release/v1`, on pushes and PRs to `release/v1`. Jobs: build and
  unit tests (`go build ./...`, `go test ./...`), one job per local suite (`cli-v0-local` and
  `cli-v1-local`), `rego` (`make -C v1 test-rego lint-rego` on the opa and regal that
  `open-policy-agent/setup-opa` and `setup-regal` install, pinned by SHA in the workflow, since
  `actions.lock` and the root `.plumber.yaml` come from `main`), `docs` (`make -C v1 docs` on the usage
  that `jdx/mise-action` installs, uploaded as the `plumber-docs` artifact), one job per provider for
  `test/v1/e2e` (`cli-v1-e2e-github` with the workflow's own token, `cli-v1-e2e-gitlab` with the
  `PLUMBER_E2E_GITLAB_TOKEN` secret, which fork PRs don't get, so it skips them), golangci-lint on `v1/`
  through `golangci/golangci-lint-action` (same version and arguments as `make -C v1 lint`), and
  `scope`, which checks the paths a PR changes and that go.mod and go.sum only gain lines (rule 2). `scope` skips `sync/` branches of this
  repository, because a sync from `main` changes files everywhere.
- `branches: [main]` on the `pull_request` trigger of `plumber-action.yml`,
  `claude-pr-checks.yml`, `install-channels.yml` and `scripts-test.yml`, so they don't run on PRs
  to `release/v1`. GitHub reads a PR's workflows from the PR's own tree and has no per-branch switch, so
  this filter is the only way. `ci.yml` and `codeql.yml` already have it; `release.yml` and
  `scorecard.yml` don't run on PRs.
- `.agents/skills/`, symlinked from `.claude/skills/`, and `skills-lock.json`: the humanizer skill
  (MIT, see its `LICENSE`), the use-modern-go skill (JetBrains/go-modern-guidelines) and our own
  delete-comment skill, which isn't in the lock file because it has no upstream.

## Known CLI quirks the suite records

Goldens record current behavior, quirks included. Fix a quirk on `main`; the next sync brings the
fix to `release/v1` and the golden diff shows it.
- `config view --explain` prints its provenance lines in random order (map iteration in
  `cmd/config_explain.go`), so its row compares sorted lines.
- `config view` with no `.plumber.yaml` exits 0 and shows the defaults.
- GitHub ISSUE-410 says a job is weakened by `allow_failure: true`, the GitLab keyword, when the
  workflow sets `continue-on-error: true` (`TestGitHubIssue410/default`).

## Issues

- The [board](https://github.com/orgs/getplumber/projects/1/views/18) lists every issue of the refactoring.
