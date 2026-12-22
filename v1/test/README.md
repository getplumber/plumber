# The black-box suites

The suites build `plumber`, run it as a user would and compare the result with a golden file. Rules 5 to 7 of
[AGENTS.md](../AGENTS.md) say what they are for, and
[ADR 0012](../docs/adr/0012-golden-suites-run-the-binary.md) why they work the way they do.

| Package | Runs | Needs |
|---|---|---|
| `v0/local`, `v1/local` | Inputs that make no backend request: help, usage errors, `config`, `explain`, … | nothing |
| `v0/e2e`, `v1/e2e` | One test per ISSUE code, against the provider's fixture repository | a token |
| `corpus` | Ten real projects, each analyzed with the old CLI and a second binary whose results are compared ([Reference repositories](../docs/project-structure.md#reference-repositories)) | both tokens |

## Adding a local row

- Add it to the table of the command's file, such as `config_test.go`, and put its input files in `testdata/inputs/`. A
  new command group gets its own file, and a new command a `--help` row in `help_test.go`.
- Write its golden, `testdata/golden/<Test>/<row>.yaml`.
- A command rewritten in v1 keeps the file, test, row and golden names it has in `v0/local`, so that
  `diff -r test/v0/local test/v1/local` shows what the rewrite changes. `v0` keeps its rows until the switch.
- When you remove a row, delete its golden: nothing else reports it.

## Adding an e2e row

A row runs `plumber analyze <fixture repo> --branch issue-<number> --controls <control> -o report.json` on
`getplumber-examples/plumber-cli-e2e` (GitHub) or `getplumber/examples/plumber-cli-e2e` (GitLab). It covers a code that
the fixture raises from its own files and settings, and fetches nothing from another repository.

1. Create the `issue-<number>` branch in the fixture repository, with a comment that names the code. The project keeps
   no copy of the fixtures.
2. Add `TestGitHubIssue<number>` or `TestGitLabIssue<number>`, with one row per configuration: `default` with no
   config, the others named after their file in `testdata/<provider>/inputs/`.
3. Write the golden from a run you have read. It has the command, the exit code and the normalized JSON report.

On v1, `--controls` runs every check of the control that is on, so a fixture that breaks two of them shows both. A row
only passes the flags the rewrite has so far. With no `.plumber.yaml` in the sandbox, it runs the built-in default.

Run one test from `v1/` with `go test -tags cli,e2e -run TestGitHubIssue102 ./test/v1/e2e`.

## Running the e2e suites

- The rows of v1 need read access and nothing more, except GitLab rows 501, 503, 505, 506 and 601. Those also read the
  project's settings, like v0's rows 501 and 505 (both providers) and 503, 506 and 601 (GitLab). They need
  Administration read on the GitHub fixture, and on GitLab the `read_api` scope and the Maintainer role. With less, they
  report the settings as unknown and their goldens differ.
- Keep the settings of the fixtures: `main` protected without code owner approval on both. On GitLab, also keep merge
  commits, let committers approve and link no security policy project.
- Keep `issue-402-ref` on the GitLab fixture as both a branch and a tag. The `issue-402` branch includes
  `templates/build.yml` from the fixture itself at that ref, so the row raises ISSUE-402 without reading another
  repository.
- Rows run one at a time, because gitlab.com throttles two analyses at once. A throttled row is retried up to 3 times, a
  minute apart. GitHub's hourly limit fails it at once. A full GitHub run takes about 120 API requests.
- The daily run of monorepo#651 doesn't exist: GitHub only schedules workflows of the default branch.

## ISSUE codes the e2e suite doesn't test

Some of these could get a row later:

| Why | Codes |
|---|---|
| Benched in `configuration/registry.go`: the control never runs | GitHub 208, 210-215, 303, 305, 306, 308, 418-422, 704, 706, 708, 709, 711, 712, 901-905 |
| Needs a remote action (its metadata, source or upstream refs), often `actions/checkout` | GitHub 307, 310, 402, 701, 702, 703, 705, 707, 713, 716, 802, 804 |
| Needs a remote include, component or template | GitLab 403, 404, 406, 409, 414. `analyze-offline-forbidden-versions` and `analyze-offline-untrusted-components` in `local` raise 404 and 414 |
| Needs a CI/CD variable on the fixture project | GitLab 201, 202 |
| Needs GitLab Premium approval rules | GitLab 502, 504 |
| The message has the number of members, which changes with the team | GitLab 507 |
| No fixture job asks for its runner through a variable. `analyze-offline-authorized-runners` in `local` raises it | GitLab 512 |
| Never raised on GitHub: the GitHub parser doesn't fill `job.Services` (a CLI bug, fix it on `main`) | GitHub 412, 413 |

## Known quirks of the old CLI

Goldens record them. Fix one on `main`: the next sync brings the fix, and the golden diff shows it.

- `config view --explain` prints its lines in random order, so its row compares sorted lines.
- `config view` with no `.plumber.yaml` exits 0 and shows the defaults.
- GitHub ISSUE-410 blames `allow_failure: true`, the GitLab keyword, when the workflow sets `continue-on-error: true`.
