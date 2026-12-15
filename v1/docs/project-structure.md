# Project structure

The layout of the rewritten CLI, how it reads its configuration and repositories, where its documentation
lives, and the order of the rewrite.

The new CLI is written from scratch under `v1/` and imports nothing from the packages at the repository root.
The old code is a reference, deleted at the switch (step 15). It was not worth moving: one `cmd/` package of
51,000 lines, flags in package variables, one pipeline model that fits neither provider, policies tested from
Go, and public packages that were never designed as an API. The suite in `v1/test` runs the built binary, so
it judges both CLIs.

The layout takes from well-known Go CLIs:

- a thin `main` and an options struct per command, with the work outside the command package (helm)
- one package per command group, and a reference generated from the cobra tree (kubectl)
- command wiring, logging and exit codes (golangci-lint)
- a small public `pkg/` for one consumer, the platform backend, and `internal/` for the rest

## Target layout

Packages marked with a step number don't exist yet.

```
v1/
  cmd/plumber/main.go        build info, run the root command, exit code
  pkg/                       the API the platform imports (see Public API)
    config/                  the .plumber.yaml types, their defaults and the catalog of ISSUE codes
      control/               what both providers share: the enabled toggle, the catalog's types, common issues
      github/ gitlab/        each provider's controls, one file per control
      mise/                  the mise-en-place checks, on both providers, one file per check
    identity/                finding identity (11)
    gitlab/                  fetch and parse a GitLab project, as the platform's snapshot worker does (11)
  internal/
    cli/                     the root command, and one package per command group
    log/                     the zerolog logger
    preflight/               checks the token and rights the chosen options need (9)
    gitrepo/                 go-git: the remote, branch and HEAD of a local clone (9)
    provider/github/ gitlab/ fetch, parse, resolve and read settings; model/ holds the typed document
    policy/                  runs a list of controls in one OPA evaluation
      policies/              embedded Rego (see Policies)
    finding/                 findings and attack paths
    score/                   the score and its gates (9)
    output/                  exit codes, and one package per format: json, then csv, sarif, ocsf, junit, glsast, pbom, text (13)
    publish/                 score push, platform push, MR comment, badge
  docs/
    user/                    the user guides, published on getplumber.io (14)
  test/                      the black-box suite
```

Names of packages that don't exist yet are settled when they are written.
[analyze-flow.md](analyze-flow.md) shows how they work together in a run of `analyze`.

Rules for the code:

- Nothing under `v1/` imports the old packages. `depguard` fails the lint when it does.
- Only `internal/cli` imports cobra and binds flags. Other packages take their inputs as arguments and write to
  an `io.Writer`, so a unit test calls them directly. Nothing uses viper's global: each command that reads the
  configuration builds an `env.Env` with `env.New()`, which holds its own instance. Only `internal/env` imports
  viper.
- Only `internal/env` reads `.plumber.yaml`: `pkg/config` touches no file. Viper finds and reads the file, and the
  `PLUMBER_*` variables. Only `internal/gitrepo` imports go-git. Nothing runs the `git` binary.
- No package-level state: no flag variables, and no `init` that registers anything.
- A command writes its output to cobra's writers, logs through the logger its constructor takes, and reports
  its own errors. Only `main` exits ([ADR 0002](adr/0002-commands-report-their-own-errors.md)).
- There is no provider-neutral pipeline model. Each provider parses its own document, with the file and line of
  every node, and its policies read that document. Logic two providers share goes in `policies/lib`.
- A CI file that doesn't match its provider's schema gives a warning, never an error
  ([ADR 0005](adr/0005-leave-out-what-the-model-cannot-read.md)).

## Public API

`platform/backend` in [getplumber/monorepo](https://github.com/getplumber/monorepo) imports the old packages:

| Today | What it uses | New home |
|---|---|---|
| `configuration` | `ControlsConfig`, `LoadPlumberConfigFromBytes`, `ValidControlNames`, `ExtendsPlumberDefault`, `ConfigSchemaFor`, `SchemaField`, `ParseRequiredExpression`, `Configuration`, `NewDefaultConfiguration` | `pkg/config`; its Go types replace `ConfigSchemaFor` |
| `defaultConfig` | `Get` | `pkg/config` |
| `control` | `Catalog`, `CatalogDocument`, `CatalogControl`, `CatalogIssueType`, `GitLabControls`, `ScoreLetterFromPoints` | `pkg/config`; the step that writes the score decides where the score letter goes |
| `capability` | `BuiltinYAML` | `pkg/config` |
| `finding/identity` | `Fields`, `FromMap`, `Of`, `RecipeVersion` | `pkg/identity` |
| `gitlab` | about 25 functions and types: project details, CI configuration, variables, protections, approvals, security policies, includes and components | `pkg/gitlab` |

- A package or an exported name of `pkg/` exists because the platform or the new CLI needs it. Its name
  explains itself, since the code has no comments, and no cobra or viper type appears in a signature.
- The platform moves once, at step 20. It stores policies under the v0 names, which the released CLI reads, so
  an earlier move would have to translate them back.
- Until the switch, `release/v1` has no release. The platform then pins a pre-release tag, `v1.0.0-alpha.N`,
  never a pseudo-version. The workflow that pushes these tags comes with the move.
- Import paths keep their `v1/` directory after the switch: `github.com/getplumber/plumber/v1/pkg/config` names
  a directory, not a major version.

## Configuration

The Go types of `pkg/config` are the only model of `.plumber.yaml`. There is no JSON Schema, so editors get
none, and Go checks the allowed values. [config-reference.md](config-reference.md) describes every key.

- Keys are snake_case and `version` is `3.0`. A check sits at `<provider>.<control>.<check>`
  ([ADR 0013](adr/0013-one-control-per-topic.md)). `config migrate` will rewrite a v0 file, with the names of
  [feature-inventory.md](feature-inventory.md#key-names-in-v1).
- The built-in default is Go code, `config.Default()`, and there is no default YAML file. `config generate` will
  build its file from it. [ADR 0011](adr/0011-what-the-built-in-default-leaves-out.md) says what it leaves out.
- Each check has its settings, default and ISSUE codes, with their texts, in one file
  ([ADR 0014](adr/0014-issue-codes-live-in-go.md)).

`analyze` and `config validate` each build an `env.Env` with `env.New()`. Its Viper instance reads the variables
prefixed with `PLUMBER_` ([ADR 0016](adr/0016-viper-loads-the-configuration.md)). `Env.Load` takes the file that
`-c/--config` names, then the one in `PLUMBER_CONFIG`, which must then exist. Otherwise Viper looks for
`.plumber.yaml` from the working directory up to the root, and none means the built-in default:

1. Viper reads the file. A YAML error names the file.
2. `config.Check` checks the settings. A file of the old CLI is an error that points to `plumber config migrate`.
   Each key must be one the Go types have: the error gives the path of a key it doesn't know, and the right
   spelling, the closest key or the valid ones. `version` must be `"3.0"`.
3. `viper.Unmarshal` decodes them on top of `config.Default()`, with `config.DecoderConfig`. A value of the wrong
   type is an error ([ADR 0010](adr/0010-decode-the-configuration-with-mapstructure.md)).

Every file overlays the built-in default ([ADR 0015](adr/0015-every-file-overlays-the-default.md)). Step 9 binds
a flag and a `PLUMBER_ANALYZE_*` variable to each `analyze:` key, and Viper lets them win over the file. Checks
that span several values, such as the syntax of a `required` expression, come with the code that needs them.

The `analyze:` section holds the options that decide what a run checks:

```yaml
analyze:
  resolve_depth: max
  sanity: true
  min_score:
    static: A
    depth: C
    sanity: A
  fail_warnings: true
```

Its other keys are `min_points`, `controls`, `skip_controls` and `score_profile`. An option that describes one
run stays a flag only: the target, project, branch, provider, URLs, outputs, `--print`, publishing and tokens. A
flag wins over its `PLUMBER_ANALYZE_*` variable, which wins over the file. Platform mode forces none of them.

## Repository access

Remote repositories are read through the provider's API, at one commit, and never cloned
([ADR 0004](adr/0004-read-a-branch-at-one-commit.md)).

- GitHub: one GraphQL query returns the commit and the workflow files. REST only reads a blob that GraphQL
  truncates, and what GraphQL has no field for.
- GitLab: three REST calls through client-go, for the default branch, the commit and `.gitlab-ci.yml`.
- By default a run reads the target's own files and nothing else. Imported material needs `--resolve-depth`, and
  the settings APIs need `--sanity` ([analyze-flow.md](analyze-flow.md)).
- A project referenced many times at the same ref will be read once per run.
- A local run will open the clone with go-git to read its remote, branch and `HEAD`.

## Policies

The policies follow the [Rego style guide](https://github.com/open-policy-agent/rego-style-guide).
[Regal](https://github.com/open-policy-agent/regal) enforces it with every rule on, next to `opa fmt` and
`opa check --strict`. A rule turned off names one rule and says why.

- A check's package is its path in the configuration: `github.container.forbidden_tags` is in
  `github/container/forbidden_tags/`. Shared functions are in `lib/<topic>/`, and the entrypoint is `plumber`.
- An analyzer makes one evaluation, of `data.plumber.deny`, on `{provider, document, controls}`. `plumber.rego`
  runs the policy of each check, with the check's settings as `input.config`, and adds the control's name to the
  findings. Each provider's `controls.go` builds the list of controls
  ([ADR 0009](adr/0009-the-policy-engine-has-its-own-model.md)).
- A policy returns the code, file, line and message of a finding. Go adds the severity and sorts.
- Every rule that raises a finding has a title, a description and `entrypoint: true` as metadata.
- There is no input schema: it would be one more copy of the model to keep in sync.

Policies are tested in Rego, at 100% coverage. Each has a `_test.rego` next to it, which reads small provider
documents from `testdata/inputs.yaml`, with at least one case that raises the finding and one that doesn't. Go
tests only check the wiring.

CI installs opa at the version of the OPA library in go.mod, so the tests run on the evaluator the CLI embeds.
Brew may install a newer one: CI is the reference.

## Documentation

The user documentation moves from [getplumber.io](https://github.com/getplumber/getplumber.io), where it is
maintained by hand, to this repository:

- Guides in `v1/docs/user/` (step 14), in Markdown with front matter (title, description, sidebar order). GitHub
  alerts (`> [!NOTE]`) stand for the site's `Aside` component. The import settles how a page separates GitHub
  from GitLab, which the site turns into tabs.
- The docs bundle: the command reference and a copy of `config-reference.md`. Its own PR builds it and decides
  how the command reference is written.

A test fails when a command or a flag has no description. Nothing checks that `config-reference.md` has every
key, so a review does.

The bundle has no file for the checks and their ISSUE codes. The site keeps its own `issues.ts` and
`controlIds.ts` until step 19.

From the switch on, each release attaches the bundle as `plumber-docs-<version>.tar.gz`, with the guides and a
`manifest.json`. The site pins a CLI version and renders its bundle at build time.

## Reference repositories

The e2e rows use small fixtures. These ten projects check that the rewrite of `analyze` changes nothing by
accident on real CI configurations. Each is pinned by tag and commit, so a tag that moves fails its row.

| Provider | Project | Tag | Commit | Why |
|---|---|---|---|---|
| GitHub | [nodejs/node](https://github.com/nodejs/node) | v26.13.1 | `e9c277643b0249c50f6e6de5413be8a88ea11b6a` | 46 workflows, the most of the set |
| GitHub | [vercel/next.js](https://github.com/vercel/next.js) | v16.4.6 | `54b876b6b161b0ecda19562eb264bec637e60d6d` | 28 workflows, a JavaScript monorepo |
| GitHub | [microsoft/vscode](https://github.com/microsoft/vscode) | 1.147.0 | `8a14f0cc1b08d531eb83255ea3764ae22aa932b5` | 19 workflows, TypeScript |
| GitHub | [hashicorp/terraform](https://github.com/hashicorp/terraform) | v1.17.2 | `ae094fc0ee6d4f3d2a990b40ac48a6d2dbaeb53e` | 11 workflows, Go |
| GitHub | [kubernetes/kubernetes](https://github.com/kubernetes/kubernetes) | v1.37.2 | `c50e5395f1ae2d4a2c05f28fdcc38c0916cc1a32` | No workflow: a repository with nothing to analyze |
| GitLab | [gitlab-org/gitlab](https://gitlab.com/gitlab-org/gitlab) | v19.6.0-ee | `4bcb6b6625b9d874eba1efd7bc36cdf075cdc27f` | A very large CI with local includes and rules |
| GitLab | [gitlab-org/gitlab-runner](https://gitlab.com/gitlab-org/gitlab-runner) | v19.5.3 | `33227fd48c5b411d0b49a74e129d187728abcc3b` | Go |
| GitLab | [inkscape/inkscape](https://gitlab.com/inkscape/inkscape) | INKSCAPE_1_4_4 | `dcaf3e7d9e6724cd18d6bd2b4f3d4f12ab691871` | C++, built for several platforms |
| GitLab | [wireshark/wireshark](https://gitlab.com/wireshark/wireshark) | v4.6.10 | `eac916f07299d095108380200a1f3a5abb31d943` | C, the latest 4.6 |
| GitLab | [fdroid/fdroidclient](https://gitlab.com/fdroid/fdroidclient) | 2.0.3 | `522dd82fa60ac52b31cccf9a457707477a3ce238` | Android |

The harness will be `v1/test/corpus`, a package of `_test.go` files with the `corpus` build tag and its own copy of
the shared code. Each row analyzes a project with both binaries, the new one with
`--resolve-depth=max --sanity`, and compares the normalized reports. A difference fails the row unless
`testdata/expected/<provider>/<row>.yaml` lists it with its reason. At the switch, the last agreed reports become
goldens.

It needs both tokens and many API requests, so it runs one row at a time, with the e2e retry rules, and never on
a PR. Run `make -C v1 test-corpus` (or `-github`, `-gitlab`) by hand before an analyze step merges. The step that
writes it settles how the old binary is pinned: whether `--branch <tag>` works on both providers, and whether a
run inside a shallow clone reads the files on disk or the default branch through the API.

## Rewrite order

Each step is one issue and one PR against `release/v1`, on the
[board](https://github.com/orgs/getplumber/projects/1/views/18). Every step:

- keeps `make -C v1 test-integration` green, and the e2e target of each provider it touches;
- applies the decisions of [feature-inventory.md](feature-inventory.md) and explains each golden change in its PR;
- notes in its PR the guide pages that change, for step 14;
- reads the old code as it is after the last sync from `main`.

Done:

1. Skeleton: root command, `version`, exit codes.
2. Tracer: `container.forbidden_tags`, end to end on both providers.
3. Config model: the types and defaults of `pkg/config`.
4. Docs bundle: the command and configuration references.
5. `completion`, the catalog and the built-in capability list in `pkg/config`. The `catalog` and `capabilities`
   commands are not rewritten.
6. `explain`: reads the catalog. `-a` and its flags come with step 13, which writes the report and the run cache
   they read.

To do:

7. `config`, in five issues:
   - monorepo#798: loading and `config validate`. From this step, `enabled: false` in the file turns a control
     or a check off. Every config in `test/v1/local/testdata/inputs` fails the way its golden expects.
   - monorepo#969: `view`, with `resolve` merged into it, and `diff`. `view` prints the built-in capabilities, as
     the old CLI does.
   - monorepo#970: `generate` and `slim`.
   - monorepo#971: `migrate`.
   - monorepo#972: `init`.
8. `score-compare`: not rewritten. Its rows go at the switch.
9. `analyze` inputs: flags and their `analyze:` keys, the target, the ref (branch, tag or commit),
   `--resolve-depth`, `--sanity`, the score gates, preflight, and the usage errors raised before any request. The
   design is [analyze-flow.md](analyze-flow.md).
10. Reference harness: `v1/test/corpus`, first with the old binary on both sides, to prove that its reports don't
    change between two runs. The OCSF one did in monorepo#688.
11. GitLab provider, on top of step 2:
    - static: `pkg/gitlab`, the typed model with `include:local`, CI/CD variables and the custom CI file path of
      the project settings, then the policies, one control per PR. The model already expands what one file
      settles ([ADR 0007](adr/0007-resolve-what-one-gitlab-file-settles.md)).
    - resolve: the `ciConfig` merge, and which include brought which job.
    - sanity: the settings and their policies.

    Each PR adds the `TestGitLabIssue*` rows of its checks to `test/v1/e2e`. `pkg/identity` comes with the first
    findings the platform reads.
12. GitHub provider: the same stages, with actions and reusable workflows in resolve, and protections, rulesets,
    environments, workflow states and default token permissions in sanity.
13. Outputs: one PR per format (json, csv, sarif, ocsf, junit, glsast, pbom), each with its offline rows. The JSON
    report gets a schema version and the three scores, and loses the v0.2.x blocks. The json PR also brings the run
    cache and `explain -a`, `--run`, `--project` and `--provider`, with the `explain-attack-*` rows.
14. Guides import: the 8 pages of the site copied to `v1/docs/user/`, brought up to date and added to the bundle.
    The site keeps its copy until step 16.
15. Switch: the release build, `action.yml`, `templates/plumber.yml` and the `Dockerfile` use `v1/cmd/plumber`, and
    releases attach the docs bundle.
    - The old packages go, with `test/v0`, `golden-local-diff.md`, `golden-e2e-diff.md` and
      `default-config-diff.md`.
    - The Action and the component default to `--resolve-depth=max` and `--sanity`, so their users keep what
      today's CLI checks.
    - `go.mod` moves to the latest Go release and drops its `toolchain` line.
    - This changes paths outside `v1/`, so it needs a decision on rule 2 of [AGENTS.md](../AGENTS.md) first. From
      then on, `main` takes `release/v1`.
16. Site switch, in getplumber.io: the site renders the bundle of a pinned release, deletes the moved pages and
    redirects their URLs.
17. Build tools: `v1/mise.toml` pins Go, golangci-lint, opa and regal with [mise](https://mise.jdx.dev/), at the
    versions `v1.yml` uses, and replaces the brew installs. The step decides whether `v1.yml` uses
    `jdx/mise-action` or a check that both pin the same versions.
18. Checks of [zizmor](https://github.com/zizmorcore/zizmor) and
    [poutine](https://github.com/boostsecurityio/poutine): first an inventory in `v1/docs/` that maps each of their
    rules to an existing check, a new one, or the reason to leave it out. Then the missing checks, one family per
    PR, with Plumber's own ISSUE codes.
19. Docs data for the site: adapt step 4 to [plumber#595](https://github.com/getplumber/plumber/issues/595), where
    the CLI generates the facts and the site owns the layout. The step first settles where the guides live, whether
    the release commits the data to the site or the site downloads it, and how the checks and ISSUE codes of
    `pkg/config` reach the site, since no command prints them all.
20. Platform: `platform/backend` moves to the `pkg/` packages, and its stored policies to the v1 names
    ([monorepo#939](https://github.com/getplumber/monorepo/issues/939)).

Steps 11 and 12 can run in either order, and 13 can start when one of them is done. Every PR of steps 11 to 13 runs
the corpus of its provider and lists each new expected difference. Step 17 can run at any time, step 18 needs both
providers and the switch, step 19 the finished docs, and step 20 comes last.
