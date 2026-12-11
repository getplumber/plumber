# New in v1

What the rewrite adds or changes compared with the old CLI (v0). Each row says how v1 differs.
Built rows point to the code under `v1/`, and planned rows link the section that specifies
them. This file only summarizes: the decisions live in [feature-inventory.md](feature-inventory.md),
[project-structure.md](project-structure.md) and [analyze-flow.md](analyze-flow.md). What v1
drops is listed in [Removed in v1](#removed-in-v1).

## CLI and flags

| Feature | Change from v0 | Status |
|---|---|---|
| `version --json`, `version --short` | v0 has neither. `--json` prints the build info, `--short` the version alone. | Built: `internal/cli/version/version.go` |
| Hidden `--usage-spec` | Prints the commands and flags as a [usage](https://usage.jdx.dev) spec, which `make docs` turns into the command reference. | Built: `internal/cli/root.go` |
| One-line `version` | One line, `plumber has version X built with GO from COMMIT on DATE`, like golangci-lint, instead of three. | Built: `internal/cli/version/version.go` |
| Positional target | `analyze github.com/owner/repo` or `analyze <gitlab-host>/<group>/<project>`. The host names the provider, and an `https://` or `http://` scheme in any case, a trailing `/`, `.git` and `www.` are stripped; any other scheme is an error. It replaces `--provider`, `--project` and `--gitlab-url` for a remote target. | Built: `internal/cli/analyze/analyze.go` |
| Token from the environment only | `GITHUB_TOKEN` or `GH_TOKEN` for github.com, `GITLAB_TOKEN` for gitlab.com. No `gh auth token` fallback. | Built: `internal/provider/github/client.go`, `internal/provider/gitlab/client.go` |
| `analyze` flags so far | `--branch`, `--controls` and `-o/--output`. Without `-o` the JSON report goes to stdout. | Built: `internal/cli/analyze/analyze.go` |
| `--controls` checked | An unknown name is an error that lists the valid controls of the target's provider. The analyzer's constructor checks it with the target, so it fails before the token check and the fetch. The provider maps the default configuration to the policy engine's list of controls, and the selection keeps the named ones, in the list's order, duplicates included once. | Built: `internal/policy/control.go` (`Select`) |
| One control per topic | A control is a topic, such as `container`, and holds named checks, such as `forbidden_tags`: 6 controls on GitHub and 9 on GitLab, where v0 has 27 on each. `--controls`, the findings and the errors name the control; v0 uses one camelCase key per check (`containerImageMustNotUseForbiddenTags`). A check turns off in the file, not on the command line. Each provider's `controls.go` maps the checks that have a policy to the engine's list, and a test checks that it holds exactly those, each at a path of the section. Reasons: [ADR 0013](adr/0013-one-control-per-topic.md). | Built: `internal/provider/github/controls.go`, `internal/provider/gitlab/controls.go` |
| Bare `plumber` prints help | The root command prints its help, with a new description. | Built: `internal/cli/root.go` |
| No usage dump on error | An error prints one line, not the command's usage. | Built: `internal/cli/root.go` |
| `--resolve-depth N\|max` | A run is static by default. The flag fetches imported actions, reusable workflows, includes and components down to N levels (budget of 100). On GitLab it is 0 or `max`. | Planned: [feature-inventory.md](feature-inventory.md#analyze-flags), [analyze-flow.md](analyze-flow.md#resolve) |
| `--sanity` | Settings, protections and rulesets are read only when asked. v0 reads them whenever a control needs them. | Planned: [feature-inventory.md](feature-inventory.md#analyze-flags), [analyze-flow.md](analyze-flow.md#sanity) |
| Per-stage score gates | `--min-score static=A,depth=C,sanity=A`. A gate on a stage that is off is a usage error. | Planned: [analyze-flow.md](analyze-flow.md#evaluation-score-outputs-and-exit-code) |
| GitLab-only flags warn on GitHub | `--glsast`, `--mr-comment`, `--badge` and `--ci-config-path` warn instead of being ignored. | Planned: [feature-inventory.md](feature-inventory.md#analyze-flags) |
| `config` subcommands | `config migrate` takes `-c` and `-o` like its siblings, `config view -o` takes over from `config resolve`, `config diff` honours `extends`. | Planned: [feature-inventory.md](feature-inventory.md#commands) |
| Local target without `git` | go-git reads the remote, branch and HEAD. No `git` binary needed. | Planned: [project-structure.md](project-structure.md#repository-access) |
| Branch, tag or commit | The ref can be any of the three. | Planned: [project-structure.md](project-structure.md#rewrite-order) |

## Configuration

| Feature | Change from v0 | Status |
|---|---|---|
| `PLUMBER_*` environment | The global viper reads `PLUMBER_<KEY>`. It is set up once, before any command runs. | Built: `internal/cli/root.go` |
| snake_case keys, checks at their path | Every key is snake_case and `version` is `3.0`. A check sits at `<provider>.<control>.<check>`, with no `controls:` level. The control and the check each have an `enabled` key, and the check runs when both are on. A v0 file has keys v1 doesn't know. | Built: `pkg/config/github/`, `pkg/config/gitlab/`; table in [feature-inventory.md](feature-inventory.md#key-names-in-v1) |
| Own default, in Go | v1's default is Go code, `config.Default()`, with the old default's values plus `analyze`. v0 embeds a YAML file. [default-config-diff.md](default-config-diff.md) compares the two until the switch. | Built: `pkg/config/default.go`, the control files of `pkg/config/github/` and `pkg/config/gitlab/` |
| Two-stage load | Layer with viper (file, env, flags), then `config.Decode` on top of `config.Default()`, where an unknown key is an error. | Built in part: `pkg/config/decode.go`; the viper layers come in step 7 |
| `analyze:` section | `resolve_depth`, `sanity`, `min_score`, `min_points`, `fail_warnings`, `controls`, `skip_controls`, `score_profile`. A flag beats its env var, which beats the file. With neither `min_points` nor `min_score`, `analyze` requires 100 points, as v0 does. | In the types (`pkg/config/config.go`); read by `analyze` from step 7 |
| mise needs `enabled` | The `mise` section, and each of its checks, must say `enabled: true` or `false`; without it `config.Decode` returns an error. v0 turns the check on. | Built in part: `pkg/config/decode.go`; commands read a file from step 7 |
| Old top-level keys fail | `controls` and `engine` at the top level, and `auth.require_auth`, are unknown keys, which `config.Decode` rejects. v0 warns. | Built in part: `pkg/config/decode.go`; commands read a file from step 7 |

The analyzers run the built-in default (`github.Default()` and `gitlab.Default()` of `pkg/config`) until `--config` comes back.

## Analysis and fetching

| Feature | Change from v0 | Status |
|---|---|---|
| GraphQL fetch | One batched query reads the files of a commit. v0 calls REST endpoint by endpoint. Cloning was measured and rejected for memory (up to 2 GiB). | Built: `internal/provider/github/client.go`, `internal/provider/gitlab/client.go`. Why: [project-structure.md](project-structure.md#repository-access) |
| GitHub in one query | One query returns the ref's commit and every `.github/workflows` blob. Blobs marked `isTruncated` are read over REST at that same commit. Both go through go-gh's clients (`github.com/cli/go-gh/v2`), always given the token from the environment, so gh's own config is never read for it. | Built: `internal/provider/github/client.go` |
| Branch, never a tag of the same name | GitHub asks for `refs/heads/<branch>`, and GitLab goes through the branches API, so a tag with the same name can't stand in for the branch. | Built: `internal/provider/github/client.go`, `internal/provider/gitlab/client.go` (`Fetch`) |
| A broken workflow doesn't stop the run | On GitHub, a workflow file that isn't valid YAML is logged as a warning and left out, and the other workflows are still analyzed. v0 reports it as ISSUE-423 through `workflowsMustBeValid`, which v1 gets with the check `workflow.invalid_workflows`. | Built: `internal/provider/github/github.go` (`Load`) |
| GitLab in one query | `project.repository` gives `tree.lastCommit` and the blobs. No ref means the default branch. The query goes through client-go's `GraphQL.Do` (`gitlab.com/gitlab-org/api/client-go`), which retries a throttled request (429). | Built: `internal/provider/gitlab/client.go` |
| Bounded requests | 60 s timeout per request. An error quotes the provider: the HTTP status, or the GraphQL messages. | Built: `internal/provider/github/client.go`, `internal/provider/gitlab/client.go` |
| Snapshot | One commit's files, read through `ReadFile` and `ReadDir`. | Built: `internal/provider/snapshot/snapshot.go` |
| Typed model per provider | `github/model` and `gitlab/model`, with the line of every node, replace v0's shared `ir.NormalizedPipeline`. | Built: `internal/provider/github/model/model.go`, `internal/provider/gitlab/model/model.go` |
| GitLab expansion in one file | Anchors, merge keys, `extends`, `!reference`, `inherit: default`, `trigger`. A job that needs an include is marked unresolved. | Built: `internal/provider/gitlab/model/model.go` |
| GitHub matrix images | An image built from `${{ matrix.X }}` becomes one image per combination, up to 64 refs and 256 jobs. | Built: `internal/provider/github/model/matrix.go` |
| Bad shape is a warning | A node that doesn't match the provider's schema is skipped as a problem and logged as a warning. Parsing goes on. | Built: `internal/provider/yamldoc/yamldoc.go`, `internal/provider/github/analyzer.go` |
| Static by default | A run reads only the target's own files. v0 resolves imports on every run. | Built (the flags that turn on more are planned): [analyze-flow.md](analyze-flow.md#behaviors-that-change) |
| Preflight | Checks the token and its rights first and exits 2 when one is missing. v0 carries on and reports settings as unknown. | Planned: [analyze-flow.md](analyze-flow.md#inputs-configuration-and-preflight) |
| Resolve stage | One aliased query per level, a stop on cycles, unfetched imports marked unresolved. On GitLab it tells which include brought which job. | Planned: [analyze-flow.md](analyze-flow.md#resolve) |
| Fetch cache | A repo@ref is read once per run. | Planned: [project-structure.md](project-structure.md#repository-access) |
| Public `pkg/` API | `pkg/config`, `pkg/catalog`, `pkg/identity` and `pkg/gitlab` for the platform, tagged `v1.0.0-alpha.N`. | Planned: [project-structure.md](project-structure.md#public-api) |

## Controls and policies

| Feature | Change from v0 | Status |
|---|---|---|
| Embedded Rego through the OPA library | Policies are compiled once. Each analyzer makes one evaluation of `data.plumber.deny`, whatever the number of controls, on `{provider, document, controls}`: the typed document and the controls to run. | Built: `internal/policy/policy.go`, `internal/policy/policies/plumber/plumber.rego:21` |
| One policy per provider, shared `lib` | `github/` and `gitlab/` each have their policy, at the check's path in the configuration (`container/forbidden_tags/`). Both call `lib/images`. | Built: `internal/policy/policies/` |
| Policies tested in Rego | `_test.rego` and `testdata/` sit next to each policy, and `make -C v1 test-rego` fails below 100% coverage. v0 tests policies from Go. | Built: `Makefile:67` |
| Regal, `opa fmt`, `opa check --strict` | Every Regal rule is on. | Built: `internal/policy/policies/.regal/`, `Makefile:80` |
| METADATA annotations | Each policy carries its title, control, check, issue codes and severities. | Built: `internal/policy/policies/*/container/forbidden_tags/policy.rego` |
| opa and regal from brew | `brew install opa regal` locally. CI pins the versions, with opa matching the OPA library in go.mod. | Built: `Makefile`, `.github/workflows/v1.yml` |
| First check | `container.forbidden_tags` (ISSUE-102 and 103) on both providers. | Built: `pkg/config/github/container.go`, `pkg/config/gitlab/container.go` |
| "Not run" status | A check whose stage was off says so instead of passing. | Planned: [analyze-flow.md](analyze-flow.md#evaluation-score-outputs-and-exit-code) |
| Checks of zizmor and poutine | Almost the same checks as [zizmor](https://github.com/zizmorcore/zizmor) and [poutine](https://github.com/boostsecurityio/poutine), from an inventory of their audits and rules, with Plumber's own ISSUE codes. | Planned: [project-structure.md](project-structure.md#rewrite-order) (step 18) |

## Output and exit codes

| Feature | Change from v0 | Status |
|---|---|---|
| Findings-only JSON | The report holds `findings`, an empty list rather than null, indented by two spaces. | Built: `internal/output/json/json.go` |
| Finding fields | Code, control, severity, file, line, job, image, tag, message. The severity is the base one (medium for 102, high for 103), the job is its key, and the line is the `image:` line in the file. | Built: `internal/finding/finding.go`. Details: [golden-e2e-diff.md](golden-e2e-diff.md) |
| Stable order | Sorted by file, line, code, job, image. | Built: `internal/finding/finding.go` |
| Findings exit 1 as a warning | `analyze` keeps its exit code as golangci-lint's `run` command does: it prints the report, logs the findings as WRN since the run worked, sets the code to 1 when there are any, and returns it as an `output.PlumberError`. An error of the analysis is logged as ERR and exits 2, as in v0, so a pipeline can tell a failed run from one that found issues. | Built: `internal/cli/analyze/analyze.go`, `internal/output/error.go` |
| One `os.Exit` | Only `main` exits: with the code of an `PlumberError`, otherwise with 2, v0's code for a usage error, after printing the error as golangci-lint's `main` does (`The command is terminated due to an error: …`). The root command prints nothing. | Built: `cmd/plumber/main.go` |
| Exit-code type | An error carries its code. The 0/1/2/3 gate order stays. | Planned: [analyze-flow.md](analyze-flow.md#behaviors-kept-from-todays-cli) |
| Schema version and three scores | Static, Depth and Sanity scores next to `plumberScore`. | Planned: [feature-inventory.md](feature-inventory.md#output-formats), [analyze-flow.md](analyze-flow.md#evaluation-score-outputs-and-exit-code) |
| One package per format | json, csv, sarif, ocsf, glsast, pbom, text. | Planned: [project-structure.md](project-structure.md#target-layout) |

## Runtime

| Feature | Change from v0 | Status |
|---|---|---|
| Cancellation on Ctrl-C and SIGTERM | `signal.NotifyContext` gives the command its context, and every HTTP request and OPA evaluation uses it, so a signal stops the work under way and the error goes out through the usual path. A second signal kills the process. v0 never reads a signal: each request starts from `context.Background()`, and GitLab retries sleep with nothing to interrupt them. | Built: `internal/cli/root.go`, `internal/provider/github/client.go`, `internal/provider/gitlab/client.go`, `internal/policy/policy.go` |
| No package-level state | Commands come from constructors with an options struct. No `init`. | Built: `internal/cli/root.go`, `internal/cli/analyze/analyze.go` |
| One analyzer per provider | `analyze` only reads the target's host and runs the `Analyzer` of its provider, whose `Run(ctx)` returns the findings. It picks the analyzer as a factory method: a map of factories by host (`github.com`, `gitlab.com`), and any other host is an error that lists the supported ones. The GitHub and GitLab analyzers select their controls in their section of the configuration, then do the token, fetch and load, and run the controls with `policy.Eval`; `analyze` prints the report. | Built: `internal/cli/analyze/analyze.go`, `internal/provider/github/analyzer.go`, `internal/provider/gitlab/analyzer.go` |
| One client per analyzer | An analyzer holds its logger, its controls and the provider's `Client`, which `NewClient` builds from the target (owner, repository and branch on GitHub; host, path and branch on GitLab). Everything about the provider's API, the token included, is in its `client.go`: `Client.Fetch` reads the token from the environment when its `Token` is empty. Unit tests point the `Client` at an `httptest` server to run offline. | Built: `internal/provider/github/client.go`, `internal/provider/gitlab/client.go`, `internal/provider/github/analyzer.go` |
| cobra stays in `internal/cli` | Only those packages import it. Commands write to `cmd.OutOrStdout()`. | Built: `internal/cli/root.go` |

## Logging

| Feature | Change from v0 | Status |
|---|---|---|
| zerolog on stderr | Colored lines without timestamp, such as `ERR unknown command`. | Built: `internal/log/log.go` |
| `PLUMBER_LOG_LEVEL` | `debug`, `info`, `warn` or `error` (anything else means info). Replaces `-v/--verbose`. | Built: `internal/log/log.go` |
| Logger passed in | The root command builds the logger on stderr and passes it to the commands that log, as golangci-lint does; `analyze` passes it on to the analyzer, which passes it to its client. The client's debug line shows the fetched commit. | Built: `internal/cli/root.go`, `internal/provider/github/client.go` |

## Build and distribution

| Feature | Change from v0 | Status |
|---|---|---|
| Build info | Version, commit and date from `-X` ldflags, plus the Go version. Without ldflags the module version is used, so `go install …@latest` reports a real version. | Built: `cmd/plumber/main.go` |
| No import of v0 | A depguard rule fails any import of the old packages. | Built: `.golangci.yml:114` |
| Strict lint | golangci-lint v2 with about 70 linters. A `//nolint` names one linter and says why. | Built: `.golangci.yml` |
| Docs bundle | `make docs` writes the command reference, generated by [usage](https://usage.jdx.dev), and the configuration reference. CI uploads them as an artifact. Attaching them to each release is planned. | Built: [project-structure.md](project-structure.md#documentation) |
| User guides in `v1/docs/user/` | The guides move next to the code. | Planned: [project-structure.md](project-structure.md#rewrite-order) |
| Switch defaults | The Action and the component run with `--resolve-depth=max --sanity`. | Planned: [project-structure.md](project-structure.md#rewrite-order) |

## Testing and tooling

| Feature | Change from v0 | Status |
|---|---|---|
| Mirrored black-box suites | `test/v0/{local,e2e}` run the old binary and `test/v1/{local,e2e}` the new one, with the same test, row and golden names and no shared code. | Built: `test/v1/local/`, `test/v1/e2e/` |
| v1 rows | Local: `TestRoot`, `TestAnalyze`, `TestHelpFlag`. e2e: `TestGitHubIssue102/103` and `TestGitLabIssue102/103`, retried when throttled. | Built: `test/v1/local/analyze_test.go`, `test/v1/e2e/github_test.go`, `test/v1/e2e/gitlab_test.go` |
| Golden diffs | [golden-local-diff.md](golden-local-diff.md) and [golden-e2e-diff.md](golden-e2e-diff.md) say how each v1 golden differs from v0, with a note on why. | Generated by a maintainer's tool outside this repository |
| Unit tests per file | One `_test.go` per file, at least 80% coverage per package. | Built: across `internal/` |
| Make targets | `test-integration(-v0\|-v1)`, `test-e2e(-github\|-gitlab)`, `test-e2e-v1-*`, `test-rego`, `lint` (`lint-go` and `lint-rego`). | Built: `Makefile` |
| Reference corpus | Ten pinned real repositories, diffed against v0. | Planned: [project-structure.md](project-structure.md#reference-repositories) |
| Tools pinned with mise | `v1/mise.toml` pins Go, golangci-lint, opa and regal, and `mise install` replaces the brew installs. | Planned: [project-structure.md](project-structure.md#rewrite-order) (step 17) |

## CI

| Feature | Change from v0 | Status |
|---|---|---|
| `v1.yml` jobs | `build`, `cli-v0-local`, `cli-v1-local`, `lint` and `rego` run on every push and PR. So do `cli-v1-e2e-github` and `cli-v1-e2e-gitlab`, which run `test/v1/e2e`, except that the GitLab one skips fork PRs. `test/v0/e2e` has no job. | Built: `.github/workflows/v1.yml` |
| `scope` job | Fails a PR that touches paths outside `v1/`, except additions to `go.mod` and `go.sum`. `sync/` branches skip it. | Built: `.github/workflows/v1.yml:175` |
| Daily e2e run | monorepo#651. | Planned: [AGENTS.md](../AGENTS.md) |

## Removed in v1

`--threshold`, `--score`, `score-compare`, `config resolve` (now `config view -o`),
`config migrate --input`, `auth.requireAuth`, the top-level `controls` and `engine` keys, the
v0.2.x JSON blocks and `-v/--verbose`. The reasons are in
[feature-inventory.md](feature-inventory.md#removals-in-v1).
