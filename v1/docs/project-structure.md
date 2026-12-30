# Project structure

The layout of v1, the rules for its code, and the order of the rewrite.

v1 is written from scratch under `v1/` and imports nothing from the packages at the repository root, which go at the
switch. The old code wasn't worth moving: one `cmd/` package of 51,000 lines, flags in package variables, one pipeline
model that fits neither provider, and policies tested from Go.

The layout takes from well-known Go CLIs:

- a thin `main` and an options struct per command, with the work outside the command package (helm)
- one package per command group (kubectl)
- command wiring, logging and exit codes (golangci-lint)
- everything in `internal/`, so that the code can change freely

## Target layout

Packages marked with a step number don't exist yet.

```
v1/
  cmd/plumber/main.go        build info, run the root command, exit code
  internal/
    cli/                     the root command, and one package per command group
    config/                  the .plumber.yaml types and their defaults, and the checks of a file
      setting/               the types several settings share, such as the enabled toggle
      github/ gitlab/        each provider's controls, one file per control
      mise/                  the mise-en-place controls, on both providers, one file per control
      loader/                finds and loads .plumber.yaml with Viper, and binds flags
      migrate/               rewrites a v0 file as a v1 file
    catalog/                 the issue codes: their severity, texts and labels, and the issues both providers share
      github/ gitlab/ mise/  the issues of each control, at the same path as its settings in config/
      builtin/               every control in one list, and the lookup of an issue by its code
    grade/                   the letters from A to E and their points
    analyzer/                the analyzers' contract, and the reads that fill the needs of their checks
      github/                the github analyzer: loads the workflows and what they import. The checks are in
                             workflow/<control>/ and repository/<control>/, one file each
        model/               the parsed files
        document/            what a check reads
        need/                the needs its checks read
        expression/          the values a `${{ }}` can give
        dataflow/            where a value comes from, through step outputs, job outputs and env
        remotecode/          the commands of a script that download code and run it
        stranger/            how a workflow runs when a stranger starts it
        attack/              the facts of the attack paths, one file per kind of path
      gitlab/                the gitlab analyzer: reads the resolved pipeline, or the CI file and its include:local
                             files offline. The checks are in ci/<control>/ and project/<control>/, and model/,
                             document/, need/, expression/ and attack/ are as for github
      mise/                  the mise analyzer: the checks are in <control>/, and model/, document/ and need/ are
                             as for github
        policyinput/         the data that several policies read
        misetest/            what the tests of its checks share
      shared/                what the controls and the attack paths of both providers share
        attack/              the links and the finder of the attack paths
        image/               image references
        refpattern/          branch and tag patterns
        runner/              the labels of runners, and what a job needs one for
      registry/              builds every analyzer from the configuration, and lists their flags
    plan/                    picks the analyzers and controls of a run, runs them and merges their findings
    check/                   checks, their needs, and the controls that group them
    policy/                  compiles the embedded Rego and evaluates one check's policy
      policies/              embedded Rego (see Policies)
    finding/                 findings and attack paths
    report/                  what a run returns: its findings and attack paths, then its score
    score/                   the letter, the points and the severities
    exitcode/                the exit codes, and the error that carries one
    output/                  one package per format: text and json, then csv, sarif, ocsf, junit, glsast, pbom (12)
    provider/                the contract of a forge, and the counter of its API requests
      github/ gitlab/        the forge's API: a session that resolves the ref and holds the token, and what the clone needs
    git/                     runs the git binary: finds the local clone, makes the sparse clone of a remote run
    workspace/               the files of a run: the working directory, or a sparse clone at the resolved commit
    shell/                   reads the shell of a CI script: its lines, the images it runs, the repository scripts it
                             calls, and the folder of each command
    glob/                    turns a glob into a regular expression
    pathglob/                matches repository paths with globs, the same way for the clone and the analyzers
    symlink/                 finds where a repository path leads once its links are followed
    log/                     the zerolog logger
    jsonkey/                 JSON key names of the Go types
    tomldoc/                 decodes TOML with the line of every key
    yamldoc/                 decodes YAML with the line of every node
    publish/                 score push, platform push, MR comment, badge (not written yet)
  test/                      the black-box suite
```

Names of packages that don't exist yet are settled when they are written.
[analyze-flow.md](analyze-flow.md) shows how they work together in a run of `analyze`.

Rules for the code:

- Nothing under `v1/` imports the old packages. `depguard` fails the lint when it does.
- Only `internal/cli` imports cobra and binds flags. Other packages take their inputs as arguments and write to
  an `io.Writer`, so a unit test calls them directly. Nothing uses viper's global: each command that reads the
  configuration builds a `loader.Loader` with `loader.New()`, which holds its own instance. Only `internal/config/loader` imports
  viper.
- Only `internal/config/loader` reads `.plumber.yaml`, and `internal/config` touches no file
  ([ADR 0016](decisions/0016-viper-loads-the-configuration.md)). Only `internal/git` runs the `git` binary
  ([ADR 0018](decisions/0018-read-a-remote-repository-through-a-sparse-clone.md)).
- Every command and flag has a description, and a test fails when one hasn't.
- No package-level state: no flag variables, and no `init` that registers anything.
- A command writes its output to cobra's writers, logs through the logger its constructor takes, and reports
  its own errors. Only `main` exits ([ADR 0002](decisions/0002-commands-report-their-own-errors.md)).
- There is no provider-neutral pipeline model. Each analyzer parses its own document, with the file and line of
  every node, and each check builds its policy's input from it in Go, in a package per control under its analyzer,
  such as `internal/analyzer/gitlab/ci/jobs`. The document lives in the analyzer's `document` and the
  needs in its `need`, so a control's package imports neither the analyzer nor another control. Logic two analyzers share goes in
  `internal/analyzer/shared`, such as the image references of `image`
  ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)).
- A model keeps the names and nesting of what it reads: the official GitHub, GitLab or mise schema for a file, and the
  API's own names for an answer, such as the includes of GitLab's lint API. It holds only what the checks read.
  - A field that Plumber works out itself goes under a field named `Plumber`, never next to the schema's: the line of a
    job is `job.Plumber.Line`. The types of these fields are in the model's `plumber.go`.
  - A small type that is ours as a whole stays as it is, such as a value with its position (`Scalar`, `Keyword`).
  - The models of GitLab's project settings (`MergeSettings`, `ApprovalRule`, `BranchRule`) use the names of our
    configuration keys instead of the API's.
  - The input of a policy never embeds a model type that has a `Plumber` field: a field that moves in the model would
    leave the input without a compile error. The check copies what the policy needs into a type of its own.
- A CI file that doesn't match its analyzer's schema gives a warning, never an error
  ([ADR 0005](decisions/0005-leave-out-what-the-model-cannot-read.md)).

A control has the same path everywhere: in `.plumber.yaml`, `config`, `catalog`, its analyzer and the policies. Go
package names have no underscore, so `merge_request` is `mergerequest` in the analyzer. `TestControlsHaveOnePath` fails when
one of them differs.

## No public API

v1 has no public Go package until after `v1.0.0` ([ADR 0026](decisions/0026-no-public-go-package-before-v1-ships.md)).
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

## Configuration

The Go types of `internal/config` are the only model of `.plumber.yaml`. There is no JSON Schema, so editors get none,
and Go checks the allowed values. [config-reference.md](config-reference.md) says how the file is found and read,
and describes every key.

- A check sits at `<block>.<control>.<check>`, where the block is `github`, `gitlab` or `mise`. The controls of a
  provider are in two groups, such as `gitlab.ci` and `gitlab.project`, so theirs sit at `<block>.<group>.<control>.<check>`.
  mise has no group: `mise.<control>.<check>`
  ([ADR 0013](decisions/0013-one-control-per-topic.md)). `config migrate` rewrites a v0 file with the names of [feature-inventory.md](feature-inventory.md#key-names-in-v1).
- The built-in default is Go code, `config.Default()`, and there is no default YAML file
  ([ADR 0011](decisions/0011-what-the-built-in-default-leaves-out.md)).
- A control has its settings and default in `internal/config`, and its issue codes with their texts at the same path
  in `internal/catalog` ([ADR 0014](decisions/0014-issue-codes-live-in-go.md)).
- Checks that span several values, such as the syntax of a `required` expression, come with the code that needs
  them.
- An option that describes one run has no key: the target, ref, controls, outputs, `--print`, publishing and tokens.
  Platform mode forces none of the options.

## Policies

The policies follow the [Rego style guide](https://github.com/open-policy-agent/rego-style-guide).
[Regal](https://github.com/open-policy-agent/regal) enforces it with every rule on, next to `opa fmt` and
`opa check --strict`. A rule turned off names one rule and says why.

- A check's package is its path in `.plumber.yaml`: `gitlab.ci.image.forbidden_tags` is in
  `gitlab/ci/image/forbidden_tags/`. A check both providers have has a policy in each, with its own `deny` rules,
  codes and messages. The decisions both copies share go in `lib/<control>/`, such as `lib.container.forbidden`;
  a library function only compares, and never parses or folds data.
- A control never reads `lib/attack/`. What it shares with an attack path is in `lib/commands/`, `lib/urls/`,
  `lib/github/` or `lib/gitlab/`, so a change to a path can't change its findings.
- The policy is the source of truth: it reads the data its Go side shapes and the settings under `input.config`, and
  decides every finding. Go only changes the data: picking nodes, resolving variables, parsing references, folding
  names. Each check is one evaluation of `data.<package>.deny`, and Go adds the control's name to the
  findings ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)).
- A policy returns the code, file, line and message of a finding. Go sorts, and gives each finding its
  severity once the paths are known ([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)).
- Every rule that raises a finding has a title, a description and `entrypoint: true` as metadata.
- There is no input schema: it would be one more copy of the model to keep in sync.

Policies are tested in Rego, at 100% coverage. Each has a `_test.rego` next to it, which builds small check inputs,
with at least one case that raises the finding and one that doesn't. The Go side of a check has its own Go tests.

CI installs opa at the version of the OPA library in go.mod, so the tests run on the evaluator the CLI embeds.
Brew may install a newer one: CI is the reference.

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
