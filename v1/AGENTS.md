# v1: the CLI refactoring

Instructions for AI coding agents and people working on the Plumber CLI refactoring,
tracked on the [CLI Refactoring board](https://github.com/orgs/getplumber/projects/1/views/18).

Read what the task needs:

| Document | What it says |
|---|---|
| [glossary.md](docs/glossary.md) | The words of the domain, one meaning each |
| [project-structure.md](docs/project-structure.md) | Layout, code rules, public API, policies, rewrite order |
| [feature-inventory.md](docs/feature-inventory.md) | What v1 changes, adds and removes, and the v0 to v1 names |
| [analyze-flow.md](docs/analyze-flow.md) | `analyze`: target, ref, hosts, repository access, stages, score, exit |
| [config-reference.md](docs/config-reference.md) | How `.plumber.yaml` is found and loaded, and every key |
| [docs/adr/](docs/adr/) | Why the code is the way it is. Read an ADR only when you change its area |
| [test/README.md](test/README.md) | How to add a row, e2e fixtures, codes not tested, known quirks |

## Code style

- Write current, idiomatic Go for the version in `go.mod`. Before you write or change Go, run the use-modern-go
  skill and follow the whole output, even where nearby code is older:
  `sh .agents/skills/use-modern-go/scripts/run-tool.sh list --file-path <file.go>` (from the repository root).
- For the rest, follow the [Google Go Style Guide](https://google.github.io/styleguide/go/guide), its
  [Decisions](https://google.github.io/styleguide/go/decisions) and
  [Best Practices](https://google.github.io/styleguide/go/best-practices). The skill wins where they disagree.
- No comments in Go or Rego, doc comments included. [ADR 0001](docs/adr/0001-no-comments-in-code.md) says where each
  kind of comment goes instead and which directives stay. After a merge that brings comments in, run the
  delete-comment skill.
- Each Go file has its `_test.go` next to it, and each package at least 80% unit-test coverage
  (`go test -cover ./...` from `v1/`). Rego is tested with `opa test`, at 100%, never from Go.
- Run the humanizer skill on documentation, commit messages and PR descriptions.
- An agent that can't load a skill reads its file in `.agents/skills/` and applies it.

## Rules

1. Everything for the refactoring goes in `v1/`, and imports nothing from the packages at the repository root.
   `v1/pkg/` is the API the platform backend imports.
2. Don't change anything outside `v1/`, except:
   - new files in `.agents/`, `.claude/` and `.github/`, and `skills-lock.json`. Leave the files from `main` as they
     are, apart from the `branches: [main]` filter on the `pull_request` trigger of their workflows, which keeps them
     off our PRs.
   - additions to `go.mod` and `go.sum`: never a version change of a dependency `main` has, nor of the `go` directive,
     before the switch (step 13).

   If something else needs a fix, fix it on `main`, and the next sync brings it. The `scope` job of `v1.yml` fails a
   PR that breaks this rule.
3. Branch from `release/v1` and open PRs against it, never `main`:
   `git fetch origin && git switch -c <branch> origin/release/v1`. This stays true after v1 ships.
4. Until v1 ships, a maintainer merges `main` into `release/v1` through a PR:
   `git switch -c sync/main-into-release-v1 origin/release/v1 && git merge origin/main`.
   - A red suite means that a command, flag, output or control changed on `main`: add or refresh its rows.
   - No test covers `defaultConfig/.plumber.yaml`. Read its diff, copy a change into the Go default of `pkg/config`,
     and have `docs/default-config-diff.md` regenerated.
   - On a conflict in a workflow's `pull_request` trigger, keep `branches: [main]`.
   - CI doesn't run `test/v0/e2e`: run its target locally when the sync can affect a provider.

   Once v1 ships, the sync goes the other way: a maintainer releases by merging `release/v1` into `main`.
5. The black-box suites protect behavior, and a row exists because its behavior is worth protecting. `test/v0` runs the
   old CLI and `test/v1` the rewrite, with the same file, test, row and golden names. The four packages share no code.
   When you add or change a command, flag, output format or exit code, add or update its row in the same PR.
6. Local rows run offline, with no token. e2e rows run one ISSUE code each against a fixture repository.
7. Every row has a golden file, and one without it fails. Read the diff of a golden before you commit it, and say in the
   PR why each v1 golden that changes, or differs from its v0 namesake, does.
8. Run `make -C v1 lint` before you open a PR: 0 issues, with the golangci-lint version `v1.yml` pins (v2.15.0). A
   `//nolint` names one linter and says why.
9. One issue per change. An issue gets one PR, or a stack of PRs when the issue says so: each PR is based on the one
   below it, they squash-merge into `release/v1` from the bottom up, and the next one is retargeted after each merge.
   Issues live in `getplumber/monorepo`, on the board, with the Topic "CLI Refactoring". Before you open one, check
   the board for an issue that already covers the change.
10. After the last merge of an issue into `release/v1`, check the issue against what merged and close it by hand:
    `Closes` does nothing here, since `release/v1` isn't the default branch. Anything missing becomes a new issue.

A spec or an implementation plan is a working file: don't commit it. What must last goes in an ADR, in the documents
above or in the issue.

## Commands

From the repository root:

```sh
make -C v1 test-integration     # both local suites, offline. Run before every push. -v0 or -v1 runs one
make -C v1 test-e2e             # both e2e suites. Needs GITHUB_TOKEN (or GH_TOKEN) and GITLAB_TOKEN exported
make -C v1 test-e2e-github      # one provider, both CLIs (or test-e2e-gitlab)
make -C v1 test-e2e-v1-github   # one provider, the rewrite only (or test-e2e-v1-gitlab)
make -C v1 test-corpus          # the reference harness, by hand, never on a PR. Needs both tokens. -github or -gitlab runs one
make -C v1 test-rego            # the policies' tests, failing below 100% coverage. Needs opa
make -C v1 lint                 # golangci-lint, Regal, opa fmt and opa check. Needs opa and regal
```

`brew install opa regal` installs the tools. `make test` at the root doesn't run these suites, because their files
have the `cli` build tag.

## Adding a check

It goes in the file of its control, `pkg/config/<provider>/<control>.go`: its settings, its default and its ISSUE
codes, with their texts. `Setting` names the block of `.plumber.yaml` that turns a code on. When both providers have the
check, its codes go in `pkg/config/control/<control>.go`, once. Add its keys to `docs/config-reference.md`. The tests fail
when a block has no code, or when a policy raises a code the catalog doesn't have. A new code also goes in the frozen
list of `pkg/config/catalog_test.go`, and an existing one never changes
([ADR 0014](docs/adr/0014-issue-codes-live-in-go.md)).

Its policy goes in `internal/policy/policies/<provider>/<control>/<check>/`, with its tests, and gets its line in the
provider's `controls.go`.

## Generated documents

`docs/golden-local-diff.md`, `docs/golden-e2e-diff.md` and `docs/default-config-diff.md` compare v1 with the old CLI.
A maintainer regenerates them with a tool that isn't in this repository, from what each PR says about its goldens.
Don't edit them, and read them only for a task about a golden or the default configuration.

## CI

`.github/workflows/v1.yml` is the only CI of `release/v1`. When you change it, know that:

- its actions are pinned by SHA in the workflow itself, because `actions.lock` and the root `.plumber.yaml` come from
  `main`;
- `go.mod` is the only place that sets the Go version. From the switch on, it names the latest release, with no
  `toolchain` line;
- the GitLab e2e job needs the `PLUMBER_E2E_GITLAB_TOKEN` secret, which fork PRs don't get, so it skips them;
- one e2e job per provider runs at a time. GitHub keeps one more waiting and cancels the others: rerun those by hand;
- `scope` skips the `sync/` branches.

## External contributors

They don't run the suites. For a change about an ISSUE code, they give a workflow example that raises it, and a
maintainer turns it into a fixture branch and a test.
