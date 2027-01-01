# The test suites

The black-box suites build `plumber`, run it as a user would and compare the result with a golden file. A row exists
because its behavior is worth protecting. [ADR 0012](../docs/decisions/0012-golden-suites-run-the-binary.md) says why the
suites work the way they do.

| Package | Runs | Needs |
|---|---|---|
| `v0/local`, `v1/local` | Inputs that make no backend request: help, usage errors, `config`, `explain`, … | nothing |
| `v0/e2e`, `v1/e2e` | One test per issue code, against the provider's fixture repository. The mise codes share one | a token |
| `corpus` | Ten real projects, each analyzed with the old CLI and v1, whose findings are compared, and seven that only v1 analyzes, compared with a saved list ([Reference repositories](../docs/project-structure.md#reference-repositories)) | both tokens |

`score` is different: it holds the [score cases](#the-score-cases) and runs with the unit tests, offline.

## Adding a local row

- Add it to the table of the command's file, such as `config_test.go`, and put its input files in `testdata/inputs/`. A
  row that names a folder of it in `dir` runs in a copy of that folder. A new command group gets its own file, and a
  new command a `--help` row in `help_test.go`.
- Write its golden, `testdata/golden/<Test>/<row>.yaml`. In v1, `-update` does it (below).
- A command rewritten in v1 keeps the file, test, row and golden names it has in `v0/local`, so that
  `diff -r test/v0/local test/v1/local` shows what the rewrite changes. `v0` keeps its rows until the switch.
- When you remove a row, delete its golden: a golden with no row fails its test. When you remove a whole test, delete
  its folder too, because nothing reports that one.

## Adding an e2e row

A row runs `plumber analyze <fixture repo> --branch issue-<number> --controls <control> -o report.json` on
`getplumber-examples/plumber-cli-e2e` (GitHub) or `getplumber/examples/plumber-cli-e2e` (GitLab). It covers a code that
the fixture raises from its own files and settings. A GitHub fixture that needs an action uses the one on
its own `action` branch, or an `actions/*` one at a fixed version.

1. Create the `issue-<number>` branch in the fixture repository, with a comment that names the code. The number is the old
   code's. A code with no old one uses its own name in lower case, such as `gl-ci-jobs-3`. A second branch for the same
   code adds what it shows, such as `issue-406-hidden-job`. The project keeps no copy of the fixtures.
2. Add `TestGitHubIssue<number>` or `TestGitLabIssue<number>`, with one row per configuration: `default` with no
   config, the others named after their file in `testdata/<provider>/inputs/`.
3. Write the golden from a run you have read. In v1, `-update` does it (below). It has the command, the exit code and the normalized JSON report.

On v1, `--controls` runs every check of the control that is on, so a fixture that breaks two of them shows both. A row
only passes the flags the rewrite has so far. With no `.plumber.yaml` in the sandbox, it runs the built-in default.

The mise codes are the exception. `TestGitHubMiseExample` and `TestGitLabMiseExample` analyze the whole
`plumber-mise-example` repository, which has one folder per code, so one run covers every mise code but `MISE-CONFIG-1`. That
one needs a repository with no mise config, so its row uses `main` of the usual fixture. Each mise code also has a local
row, `analyze-offline-mise-*`. The two example rows are pinned to a commit: after a change in an example repository,
move the commit in the test and read the diff of the golden.

Run one test from `v1/` with `go test -tags cli,e2e -count=1 -run TestGitHubIssue102 ./test/v1/e2e`. Without `-count=1`,
Go can show the cached result of the CLI from before your change.

## Refreshing the goldens of v1

With `-update`, a v1 row writes its golden instead of comparing it:

```sh
go test -tags cli ./test/v1/local -run TestRoot -update
go test -tags cli,e2e ./test/v1/e2e -run TestGitHubIssue102 -update
```

The flag accepts whatever the CLI printed, bugs included, so read the diff before you commit it. `TestGoldenEncode` fails
on a golden written by hand in another YAML style. The v0 suites don't have the flag, because they go away at the switch.

## Adding a corpus project

1. Choose a tag that doesn't move, and add a row with its commit to `TestGitHubV1Corpus` or `TestGitLabV1Corpus`.
2. Write its list with `-update`, then read each finding in the source of the project. A wrong finding is a bug of v1.
   It stays in the list, since the list says what v1 finds, and the PR names it with its issue.
3. Add the project to the table of
   [project-structure.md](../docs/project-structure.md#projects-that-only-v1-analyzes).

```sh
go test -tags cli,corpus ./test/corpus -run 'TestGitHubV1Corpus/helm' -update
```

When a change of v1 moves a list, write it again the same way and say in the PR why each finding comes or goes.

## The score cases

Each folder of `score/testdata/cases/` is a repository and the letter its Plumber Score must have. A person decides the
letter from the meaning of each [grade](../docs/glossary.md), never from what the CLI prints.

| Path | Holds |
|---|---|
| `case.yaml` | The expected `letter`, `why` in one or two sentences, where the files come from, and what the provider would answer: branches, variables, environments, workflow states, advisories |
| `repository/` | The CI files, where the repository has them, and its `.plumber.yaml` if it has one |
| `imports/<owner>/<repository>@<ref>/` | The code of an imported action, when the letter depends on it |

- `group` is `incident` for a public attack or a real repository whose paths a person judged, `clean` for one with little
  to report, `own` for Plumber's repositories and examples, and `written` for a case made for this suite.
- `path` names the kind of attack path that gives the letter, and every D and E has one. v1 finds `injected_text`, a
  stranger's text that runs in a script, `untrusted_code`, a stranger's code or files that a job downloads and runs, and
  `poisoned_cache`, either of them in a job that writes the cache of a release, `poisoned_gitlab_cache`, a
  stranger's code in a cache that GitLab doesn't keep apart, and `malicious_dependency` and `vulnerable_dependency`, a
  dependency that an advisory names. It doesn't find `agent_on_their_code` yet.
- A C has no `path`: it is a supply chain exposure, and v1 must find one. `laterExposures` in the test lists the few that
  it doesn't find yet, with the reason.
- A fact that `case.yaml` leaves out is unknown.
- Some facts are recorded, and v1 doesn't read them, so changing one doesn't change the letter: `default_token_write`,
  `default_token_source`, `workflow_states_known`, `environments[].known`, `branch_policy`, `reviewers` and
  `prevent_self_review`, `actions[].ref_kind` and `redirected_owner`, the `tier` of a download, and the `severity` of an
  advisory.
- Code belongs to the repository's own organization when its owner has the same name: the owner on GitHub, the top-level
  group on GitLab. Anything else is a third party, a website of the same company included. GitHub's own actions, such
  as `actions/checkout`, aren't one: a tag there is a weakness, so a B.
- Captured files stay as they were, comments included. The two files in `imports/` are short rewrites of the lines that
  the attack used.
- `testdata/checkout.yaml` says which versions of `actions/checkout` refuse a fork's code, as their `action.yml` said on
  2026-12-29. A case that uses another version needs its line there.
- The case names and captured files of v0's corpus (`control/testdata/corpus`) are unchanged. Its notes explain each
  verdict in more detail, with the tiers of the old score.

`TestCases` checks that each case is complete and that v1 reads its files without a problem. `TestPaths` looks for the
attack paths: the worst one must have the letter and the kind of the case. A case without a `path` must have an exposure
when its letter is C, and nothing at all when it is an A or a B. A case whose kind v1 doesn't find yet fails once v1 finds a path with its letter. `TestLetters` computes the
score of the whole repository and compares its letter. It leaves out the findings about settings that no case describes, such as
tag protection.

To add a case, create its folder and write the letter and the reason before you run the CLI on it. Each new public attack
on a CI becomes a case.

## Running the e2e suites

- The rows of v1 need read access and nothing more, except GitLab rows 201, 202, 501, 503, 505, 506 and 601. Those
  also read the project's settings, like v0's rows 501 and 505 (both providers) and 503, 506 and 601 (GitLab). They
  need Administration read on the GitHub fixture, and on GitLab the `read_api` scope and the Maintainer role. With
  less, they report the settings as unknown and their goldens differ.
- Keep the settings of the fixtures: `main` protected without code owner approval on both. On GitLab, also keep merge
  commits, let committers approve and link no security policy project.
- Keep both fixtures public, with their repository: the rows of `TestGitHubWithoutToken` and `TestGitLabWithoutToken`
  read them with no token. Each host allows 60 such requests an hour from one address, and the row is skipped once they
  are used.
- Keep `main` of both fixtures without a mise config, for row 1010.
- Keep the `action` branch on the GitHub fixture, and its commit: row 718 uses its action.
- Keep `issue-402-ref` on the GitHub fixture as both a branch and a tag, for row 402. No rule protects the tag, so rows
  501 and 505 turn the tag check off, and row 510 only checks `v*`.
- An action of the analyzed repository itself never raises `GH-WORKFLOW-USES-3` or `-7`, so those rows use `actions/checkout`,
  with a configuration that doesn't trust GitHub.
- Keep `getplumber-examples/no-such-action` free: row 716 needs a repository that doesn't exist.
- GitHub rows 702 and 703 read live data: that `actions/create-release` is archived, and the advisories of
  `actions/download-artifact` v4.1.2. A new advisory for that version changes golden 703.
- Keep `issue-402-ref` on the GitLab fixture as both a branch and a tag. The `issue-402` branch includes
  `templates/build.yml` from the fixture itself at that ref, so the row raises `GL-CI-INCLUDE-1` without reading another
  repository.
- Keep the tags `issue-403@1.0.0` and `issue-403@1.1.0` on the GitLab fixture: the row pins the first, and the second is
  the latest. Keep the CI/CD variable `E2E_FAKE_VARIABLE` too, neither protected nor masked. Its value isn't a secret.
- A new branch changes the `branches` count in v0's goldens: 505 on GitHub, and 501, 503, 505 and 506 on GitLab.
- GitLab 510 has no row of its own: rows 501 and 505 raise it, because no rule protects the tags.
- Rows run one at a time, because gitlab.com throttles two analyses at once. A throttled row is retried up to 3 times, a
  minute apart. GitHub's API limit fails it at once. The GitHub rows of v1 take about 50 API requests.

## Issue codes the e2e suite doesn't test

On GitHub, `v1/e2e` has a row for every code v1 raises, and `v0/e2e` only for some of them. Some of these could get a row
later:

| Why | Codes |
|---|---|
| Benched in `configuration/registry.go`: the control never runs | GitHub 208, 210-215, 303, 305, 306, 308, 418-422, 704, 706, 708, 709, 711, 712, 901-905 |
| Needs GitLab Premium approval rules | GitLab 502, 504 |
| The message has the number of members, which changes with the team | GitLab 507 |

## Known quirks of the old CLI

Goldens record them. Fix one on `main`: the next sync brings the fix, and the golden diff shows it.

- `config view --explain` prints its lines in random order, so its row compares sorted lines.
- `config view` with no `.plumber.yaml` exits 0 and shows the defaults.
- GitHub ISSUE-410 blames `allow_failure: true`, the GitLab keyword, when the workflow sets `continue-on-error: true`.
