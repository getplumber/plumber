# The rewrite

The order of the rewrite, the repositories it is compared on, and what the platform uses of the old packages. This
document goes at the switch. The layout and the rules of the code are in [architecture.md](architecture.md).

v1 is written from scratch, and imports nothing from the packages at the repository root, which go at the switch. The old
code wasn't worth moving: one `cmd/` package of 51,000 lines, flags in package variables, one pipeline model that fits
neither provider, and policies tested from Go.

## What the platform imports

`platform/backend` in [getplumber/monorepo](https://github.com/getplumber/monorepo) stays on the old packages until
step 16, which chooses what becomes public. It imports:

| Package | What it uses |
|---|---|
| `configuration` | `ControlsConfig`, `LoadPlumberConfigFromBytes`, `ValidControlNames`, `ExtendsPlumberDefault`, `ConfigSchemaFor`, `SchemaField`, `ParseRequiredExpression`, `Configuration`, `NewDefaultConfiguration` |
| `defaultConfig` | `Get` |
| `control` | `Catalog`, `CatalogDocument`, `CatalogControl`, `CatalogIssueType`, `GitLabControls`, `ScoreLetterFromPoints` |
| `capability` | `BuiltinYAML` |
| `finding/identity` | `Fields`, `FromMap`, `Of`, `RecipeVersion` |
| `gitlab` | about 25 functions and types: project details, CI configuration, variables, protections, approvals, security policies, includes and components |

## Reference repositories

The e2e rows use small fixtures. These ten projects check that the rewrite of `analyze` changes nothing by
accident on real CI configurations. Each is pinned by tag and commit, so a tag that moves fails its row. The last
column is the sparse clone of a remote run, its `.git` size and time, measured once on 2026-12-16.

| Provider | Project | Tag | Commit | Why | Sparse clone |
|---|---|---|---|---|---|
| GitHub | [nodejs/node](https://github.com/nodejs/node) | v26.13.1 | `e9c277643b0249c50f6e6de5413be8a88ea11b6a` | 46 workflows, the most of the set | 9.0 MB, 1.8 s |
| GitHub | [vercel/next.js](https://github.com/vercel/next.js) | v16.4.6 | `54b876b6b161b0ecda19562eb264bec637e60d6d` | 28 workflows, a JavaScript monorepo | 7.6 MB, 2.2 s |
| GitHub | [microsoft/vscode](https://github.com/microsoft/vscode) | 1.147.0 | `8a14f0cc1b08d531eb83255ea3764ae22aa932b5` | 19 workflows, TypeScript | 4.4 MB, 1.9 s |
| GitHub | [hashicorp/terraform](https://github.com/hashicorp/terraform) | v1.17.2 | `ae094fc0ee6d4f3d2a990b40ac48a6d2dbaeb53e` | 11 workflows, Go | 1.3 MB, 1.1 s |
| GitHub | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | v1.37.2 | `c50e5395f1ae2d4a2c05f28fdcc38c0916cc1a32` | No workflow: a repository with nothing to analyze | 5.6 MB, 0.9 s |
| GitLab | [gitlab-org/gitlab](https://gitlab.com/gitlab-org/gitlab) | v19.6.0-ee | `4bcb6b6625b9d874eba1efd7bc36cdf075cdc27f` | A very large CI with local includes and rules | 23 MB, 5.6 s |
| GitLab | [gitlab-org/gitlab-runner](https://gitlab.com/gitlab-org/gitlab-runner) | v19.5.3 | `33227fd48c5b411d0b49a74e129d187728abcc3b` | Go | 0.4 MB, 2.1 s |
| GitLab | [inkscape/inkscape](https://gitlab.com/inkscape/inkscape) | INKSCAPE_1_4_4 | `dcaf3e7d9e6724cd18d6bd2b4f3d4f12ab691871` | C++, built for several platforms | 1.1 MB, 1.5 s |
| GitLab | [wireshark/wireshark](https://gitlab.com/wireshark/wireshark) | v4.6.10 | `eac916f07299d095108380200a1f3a5abb31d943` | C, the latest 4.6 | 1.1 MB, 2.0 s |
| GitLab | [fdroid/fdroidclient](https://gitlab.com/fdroid/fdroidclient) | 2.0.3 | `522dd82fa60ac52b31cccf9a457707477a3ce238` | Android | 0.6 MB, 1.9 s |

The GitLab rows analyze forks of these projects in
[getplumber/examples/corpus](https://gitlab.com/getplumber/examples/corpus), which keep their tags and commits. The
old CLI reads a project's merged CI through the `ciConfig` GraphQL query, and GitLab refuses it without the Developer
role, so on someone else's project the old CLI exits 3 with every result empty. Refresh a fork from its project before
moving its row to a newer tag.

`v1/test/corpus` is the harness: a package of `_test.go` files with the `corpus` build tag and its own copy of the
shared code. Each row checks its tag with `git ls-remote` and analyzes the project with two binaries. The old CLI is
the reference, and takes the tag with `--branch <tag>`. The rewrite takes `--ref <tag>`.

v1 is the candidate, and the harness compares how many findings each side has per key, until step 12 settles the
report. It reads the new code of each finding of the old CLI from the catalog.

- On GitLab, a finding on a job that the project's `.gitlab-ci.yml` defines is keyed by issue code, job, file and line.
  One on a job from an include is keyed by code and job, since the old CLI points at the `include:` line. One with no
  job is keyed by its code. The harness reads the job names from `.gitlab-ci.yml` at the pinned commit.
- On GitHub, a finding in a workflow of the project is keyed by issue code, job, file and line. One in an imported
  action or in a workflow of another repository is keyed by code, file and line, and counts once: v1 raises one finding
  per imported line, and the old CLI one per job that reaches it. A file of another repository is its URL. A finding
  with no file is keyed by its code, and its job if it has one.

The exit code is compared too. A difference fails the row unless `testdata/expected/<provider>/<row>.yaml` lists its
key with a reason, and a listed key that no longer differs fails it too. Each row logs the wall time of both sides.
At the switch, the last agreed reports become goldens.

It needs both tokens and many API requests, so it runs one row at a time, with the e2e retry rules, and never on a PR.
Run `make -C v1 test-corpus` (or `-github`, `-gitlab`) by hand before an analyze step merges. The GitHub rows take
about 3 minutes, v1 2 to 4 seconds a row. The GitLab rows take about 9, nearly all of it the old CLI on
gitlab-org/gitlab: v1 takes 3 to 8 seconds a row. Until the end of the refactoring, the targets skip the
gitlab-org/gitlab row, and the four others take 2 to 3 minutes. `PLUMBER_CORPUS_SLOW=1 make -C v1 test-corpus-gitlab`
runs it.

### Projects that only v1 analyzes

`TestGitHubV1Corpus` and `TestGitLabV1Corpus` analyze other projects with v1 alone, at a pinned tag, and compare the
findings with `testdata/findings/<provider>/<row>.yaml`. That file maps each finding to its count, and has the exit code.
These rows need no fork, and they are what stays of the corpus once the old CLI is gone.

| Provider | Repository | Tag |
|---|---|---|
| GitHub | [cli/cli](https://github.com/cli/cli) | v2.108.0 |
| GitHub | [aquasecurity/trivy](https://github.com/aquasecurity/trivy) | v0.77.0 |
| GitHub | [helm/helm](https://github.com/helm/helm) | v4.3.3 |
| GitHub | [goreleaser/goreleaser](https://github.com/goreleaser/goreleaser) | v2.20.7 |
| GitLab | [gitlab-org/cli](https://gitlab.com/gitlab-org/cli) | v1.141.0 |
| GitLab | [graphviz/graphviz](https://gitlab.com/graphviz/graphviz) | 16.1.3 |
| GitLab | [fdroid/fdroidserver](https://gitlab.com/fdroid/fdroidserver) | 2.4.6 |

A finding that can change with no new commit isn't compared. `testdata/v1.plumber.yaml` turns off the checks that read
the project settings or the current state of another repository: its advisories, stars, archived flag, versions, branches,
tags and sources. The rows also leave out every finding in a file of another repository, even at a commit, because the
import that leads to it can be on a branch or a tag.

Run them with `make -C v1 test-corpus-v1`. [test/README.md](../test/README.md#adding-a-corpus-project) says how to add
one.

## Rewrite order

Each step is one issue, with one PR or a stack of PRs (rule 9 of [AGENTS.md](../AGENTS.md)) against `release/v1`,
on the [board](https://github.com/orgs/getplumber/projects/1/views/18). Every step:

- keeps `make -C v1 test-integration` green, and the e2e target of each provider it touches;
- applies the decisions of [feature-inventory.md](feature-inventory.md) and explains each golden change in its PR;
- reads the old code as it is after the last sync from `main`.

Steps 1 to 7 are done: the skeleton, the `forbidden_tags` tracer, the config model, `completion`,
`explain` and the `config` commands. `score-compare` isn't rewritten, and its rows go at the switch.

8. `analyze` inputs: `--ref` (branch, tag or commit), `--min-score` with its `analyze:` key, the target, preflight,
   and the usage errors raised before any request. There is no `--sanity`. Then the analyzers (monorepo#999): one
   command runs the `github`, `gitlab` and `mise` analyzers, finds the provider from the host,
   `--provider` or the configuration file, reads a remote repository through a sparse clone, and has `--offline`.
   The design is [analyze-flow.md](analyze-flow.md).
9. Reference harness: `v1/test/corpus`, first with the old binary on both sides, to prove that its reports don't
   change between two runs. The OCSF one did in monorepo#688.
10. GitLab, on top of step 2:
    - the resolved pipeline: the lint API at the analyzed commit, the file of each job, CI/CD variables, offline
      `include:local` and `--ci-file` ([ADR 0019](decisions/0019-gitlab-reads-the-resolved-pipeline.md)). There is no
      separate static and resolve step. The connection stays in `internal/provider/gitlab`, the reads are needs of the
      `gitlab` analyzer ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)), and the platform keeps its
      own until step 16.
    - the policies, one control per PR.
    - settings: the controls of the `gitlab` analyzer that read the settings, and their policies.

    Each PR adds the `TestGitLabIssue*` rows of its checks to `test/v1/e2e`. Finding identity comes with the first
    findings the platform reads.
11. GitHub: the same stages, with actions and reusable workflows in resolve, and protections, rulesets,
    environments, workflow states and default token permissions in settings controls of the `github` analyzer.

    Then the `mise` analyzer (monorepo#1054): the checks of the old CLI, offline and on both providers.
12. The Plumber Score and its attack paths (monorepo#1094): the [score cases](../test/README.md#the-score-cases), each kind of path
    on both providers ([ADR 0023](decisions/0023-attack-paths-start-from-findings.md)), then the number, the gate ([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)) and the text report.

    Then the outputs: one PR per format (json, csv, sarif, ocsf, junit, glsast, pbom), each with its offline rows. The JSON
    report gets a schema version, and loses the v0.2.x blocks. The json PR also brings the run
    cache and `explain -a`, `--run`, `--project` and `--provider`, with the `explain-attack-*` rows.
    The score push, the MR comment and the badge go in `internal/publish`.
13. Switch: the release build, `action.yml`, `templates/plumber.yml` and the `Dockerfile` use `v1/cmd/plumber`.
    - The old packages go, with `test/v0`.
    - `action.yml` runs `analyze --provider github` and `templates/plumber.yml` runs `analyze --provider gitlab`.
    - `go.mod` moves to the latest Go release and drops its `toolchain` line.
    - This changes paths outside `v1/`, so it needs a decision on rule 2 of [AGENTS.md](../AGENTS.md) first. From
      then on, `main` takes `release/v1`.
14. Build tools: `v1/mise.toml` pins Go, golangci-lint, opa and regal with [mise](https://mise.jdx.dev/), at the
    versions `v1.yml` uses, and replaces the brew installs. The step decides whether `v1.yml` uses
    `jdx/mise-action` or a check that both pin the same versions.
15. Checks of [zizmor](https://github.com/zizmorcore/zizmor) and
    [poutine](https://github.com/boostsecurityio/poutine): first an inventory in `v1/docs/` that maps each of their
    rules to an existing check, a new one, or the reason to leave it out. Then the missing checks, one family per
    PR, with Plumber's own issue codes.
16. Platform, after `v1.0.0`: choose the public packages, move `platform/backend` to them, and its stored policies
    to the v1 names ([monorepo#939](https://github.com/getplumber/monorepo/issues/939)).
    Platform mode forces none of the options, and keeps the order of the old CLI. It pushes the report before it writes
    the outputs, and a standalone run writes first (`continueRun` in `cmd/analyze_shared.go`). The platform's verdict
    replaces the gate: a degraded run doesn't exit 3 there, and the minimum score doesn't apply (`finalizeRun` in the
    same file). Read both before the switch deletes them.
17. `config init` (monorepo#972): its questions on the v1 controls and checks, and its answers written on top of
    `config.Default()`. The switch deletes the old `cmd/init.go` and its `test/v0` rows, so this step reads them
    from the last commit before the switch, and released binaries have no `config init` between the two.
18. Documentation, in one PR, and none before it: the user guides, the command and configuration references, and
    what the site needs to render them. It settles how they are written and published.
19. Optimization (monorepo#1003): fewer requests and faster runs, each change measured on the corpus. It changes no
    finding.

Steps 10 and 11 can run in either order, and 12 can start when one of them is done. Every PR of steps 10 to 12 runs
the corpus of its provider and lists each new expected difference. Step 14 can run at any time, step 15 needs both
providers and the switch, steps 16 and 17 come after the switch, step 18 comes after them, and step 19 comes last.
