# Architecture

Plumber reads the CI/CD configuration of a repository, runs checks on it, and gives it a score. The
[glossary](glossary.md) defines the words used here.

## How a run works

`plumber analyze` goes through these packages, all in `internal/`:

1. `cli/analyze` reads the flags and loads `.plumber.yaml` with `config/loader`.
2. `plan` picks the analyzers that apply (`github`, `gitlab` or `mise`) and the checks that are on.
3. `workspace` gives the files: the working directory with `--offline`, or a small clone of the commit.
4. Each analyzer reads what its checks need, parses it into its `model` and puts it in one `document`.
5. Each check turns the document into a small input, and its Rego policy decides the findings.
6. The attack path policies link the findings to what an attacker could reach.
7. `score` turns the paths and the findings into a grade, points and severities, and `output` writes the report.

[analyze-flow.md](analyze-flow.md) has the details of each part.

The most important rule is the split between Go and Rego. **Go reads and shapes the data. The policy decides.** So a reader who
wonders why something is a finding opens one short policy. [Add a check](add-a-check.md) shows both sides on an example.

## Layout

The layout follows well-known Go CLIs: a thin `main` and an options struct per command, as in helm, one package per
command group, as in kubectl, and logging and exit codes as in golangci-lint. Everything is in `internal/`, so there is no
public Go API ([ADR 0026](decisions/0026-no-public-go-package-before-v1-ships.md)).

```
v1/
  cmd/plumber/main.go        build info, run the root command, exit code
  internal/
    cli/                     the root command, one package per command group, and flag/ and terminal/, which they share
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
      registry/              builds every analyzer from the configuration, and lists their flags and
                             the token rights of each control
    plan/                    picks the analyzers and controls of a run, runs them and merges their findings
    check/                   checks, their needs, and the controls that group them
    policy/                  compiles the embedded Rego and evaluates one check's policy
      policies/              embedded Rego (see Policies)
    finding/                 findings and attack paths
    report/                  what a run returns: its findings and attack paths, then its score
    score/                   the letter, the points and the severities
    exitcode/                the exit codes, and the error that carries one
    output/                  one package per format: text and json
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
  lint/                      our own lint rules, for Go and Rego
  test/                      the black-box suites and the score cases (see test/README.md)
```

A package whose name ends in `test`, such as `config/configtest`, holds what the tests share.

A control has the same path everywhere: in `.plumber.yaml`, `config`, `catalog`, its analyzer and the policies. Go
package names have no underscore, so `merge_request` is `mergerequest` in the analyzer. `TestControlsHaveOnePath` fails when
one of them differs.

## Rules for the code

- Nothing under `v1/` imports the packages at the repository root, which are the old CLI. `depguard` fails the lint when
  it does.
- Only `internal/cli` imports cobra and declares flags. Other packages take their inputs as arguments and write to an
  `io.Writer`, so a unit test calls them directly. Nothing uses viper's global: each command that reads the
  configuration builds a `loader.Loader` with `loader.New()`, which holds its own instance. Only
  `internal/config/loader` imports viper.
- Only `internal/config/loader` loads `.plumber.yaml`. `config migrate` reads the text of the file itself, because a
  file of the old CLI doesn't load. `internal/config` touches no file
  ([ADR 0016](decisions/0016-viper-loads-the-configuration.md)). Only `internal/git` runs the `git` binary
  ([ADR 0018](decisions/0018-read-a-remote-repository-through-a-sparse-clone.md)).
- Every command and flag has a description, and a test fails when one hasn't.
- No package-level state: no flag variables, and no `init` that registers anything.
- A command writes its output to cobra's writers and returns its errors, which the root command logs. `analyze` also
  takes a logger and logs the errors of its run. Only `main` exits
  ([ADR 0002](decisions/0002-commands-report-their-own-errors.md)).
- There is no provider-neutral pipeline model. Each analyzer parses its own document, with the file and line of every
  node, and each check builds its policy's input from it in Go, in a package per control under its analyzer, such as
  `internal/analyzer/gitlab/ci/jobs`. The document lives in the analyzer's `document` and the needs in its `need`, so a
  control's package imports neither the analyzer nor another control. Logic two analyzers share goes in
  `internal/analyzer/shared`, such as the image references of `image`
  ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)).
- A model keeps the names and nesting of what it reads: the official GitHub, GitLab or mise schema for a file, and the
  API's own names for an answer, such as the includes of GitLab's lint API. It holds only what the checks read.
  - A field that Plumber works out itself goes under a field named `Plumber`, never next to the schema's: the line of a
    job is `job.Plumber.Line`. The types of these fields are in the model's `plumber.go`.
  - A small type that exists only in Plumber, such as a value with its position (`Scalar`, `Keyword`), needs no
    `Plumber` field.
  - The models of GitLab's project settings (`MergeSettings`, `ApprovalRule`, `BranchRule`) use the names of our
    configuration keys instead of the API's.
  - The input of a policy never embeds a model type that has a `Plumber` field: a field that moves in the model would
    leave the input without a compile error. The check copies what the policy needs into a type of its own.
- A part of a CI file that doesn't match its schema is left out, and doesn't stop the run. Invalid YAML in the main
  GitLab CI file does ([ADR 0005](decisions/0005-leave-out-what-the-model-cannot-read.md)).

## Configuration

The Go types of `internal/config` are the only model of `.plumber.yaml`. There is no JSON Schema, so editors get none,
and Go checks the allowed values. [config-reference.md](config-reference.md) says how the file is found and read,
and describes every key.

- A check of a provider sits at `<block>.<group>.<control>.<check>`, such as `gitlab.ci.image.forbidden_tags`. The
  groups are `ci` and `project` on GitLab, `workflow` and `repository` on GitHub. mise has no group:
  `mise.<control>.<check>` ([ADR 0013](decisions/0013-one-control-per-topic.md)). `config migrate` rewrites a file of
  the old CLI with the names of [feature-inventory.md](feature-inventory.md#key-names-in-v1).
- The built-in default is Go code, `config.Default()`, and there is no default YAML file
  ([ADR 0011](decisions/0011-what-the-built-in-default-leaves-out.md)).
- A control has its settings and default in `internal/config`, and its issue codes with their texts at the same path in
  `internal/catalog` ([ADR 0014](decisions/0014-issue-codes-live-in-go.md)).
- Some values can't be validated by their type alone, such as the syntax of a `required` expression. `Config.Validate`
  does it.
- An option that describes one run has no key: the target, `--provider`, `--ref`, `--offline`, `--controls`,
  `--skip-controls`, `--output`, `--findings` and the tokens.

## Policies

The policies follow the [Rego style guide](https://github.com/open-policy-agent/rego-style-guide).
[Regal](https://github.com/open-policy-agent/regal) enforces it with every rule on, next to `opa fmt` and
`opa check --strict`. To turn a rule off, name only that rule and write the reason.

- A check's package is its path in `.plumber.yaml`: `gitlab.ci.image.forbidden_tags` is in
  `gitlab/ci/image/forbidden_tags/`. A check both providers have has a policy in each, with its own `deny` rules, codes
  and messages. The decisions both copies share go in `lib/<control>/`, such as `lib.container.forbidden`; a library
  function compares, and leaves parsing and folding to Go, except in `lib/scripts/`, `lib/github/` and
  `lib/attack/mise/`.
- A control never reads `lib/attack/`. What it shares with an attack path is in `lib/commands/`, `lib/urls/`,
  `lib/github/` or `lib/gitlab/`, so a change to a path can't change its findings.
- The policy is the source of truth: it reads the data its Go side shapes and the settings under `input.config`, and
  decides every finding. Go only changes the data: picking nodes, resolving variables, parsing references, folding
  names. Each check is one evaluation of `data.<package>.deny`, and Go adds the control's name to the findings
  ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)).
- A policy returns the code, file, line and message of a finding. Go sorts, and gives each finding its severity once the
  paths are known ([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)).
- Every rule that raises a finding has a title, a description and `entrypoint: true` as metadata.
- There is no input schema: it would be one more copy of the model to keep in sync.

Policies are tested in Rego, at 100% coverage. Each has a `_test.rego` next to it, which builds small check inputs,
with at least one case that raises the finding and one that doesn't. The Go side of a check has its own Go tests.

CI installs opa at the version of the OPA library in go.mod, so the tests run on the evaluator the CLI embeds.
Brew may install a newer one: CI is the reference.
