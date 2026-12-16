# The `analyze` flow

The design of the rewritten `plumber analyze`, for steps 8 to 12 of the
[rewrite order](project-structure.md#rewrite-order). Built so far: reading the CI files of a remote repository,
parsing them and running the controls.

A run has five phases before the evaluation:

1. Preflight: the token is set, it can read the repository, and the ref exists. `analyze github --static` skips it.
2. Source: the files of a local clone, or of a remote repository through the provider's API.
3. Static analysis of the workflows or of `.gitlab-ci.yml`.
4. Resolve: the imported actions, reusable workflows, includes and components, as deep as they go.
5. Settings: the project settings, such as branch protection, read when an enabled check needs them.

## Overview

```mermaid
sequenceDiagram
    autonumber
    actor U as User or CI
    participant M as main
    participant A as cli/analyze
    participant C as pkg/config
    participant PF as preflight
    participant P as provider/github or gitlab
    participant K as policy
    participant S as score
    participant O as output
    participant PB as publish

    U->>M: plumber analyze github|gitlab [target] [flags]
    M->>A: run root command
    A->>C: Load(.plumber.yaml), with the flags bound
    C-->>A: config or validation error
    A->>PF: Check(target, options, config)
    PF-->>A: ok or what is missing
    A->>P: Source(target, resolved commit)
    P-->>A: repository tree
    A->>P: Parse()
    P-->>A: provider document
    A->>P: Resolve(document)
    opt an enabled check needs settings
        A->>P: Settings(project)
    end
    A->>K: Evaluate(document, controls)
    K-->>A: findings
    A->>S: Score(findings, profile)
    S-->>A: score and attack paths
    alt standalone
        A->>O: Write(report, formats)
        A->>PB: Publish(score push, MR comment, badge)
    else platform mode
        A->>PB: Push(report) and read the verdict
        A->>O: Write(report, formats)
    end
    A->>A: gate
    A-->>M: nil or an error with its exit code
    M-->>U: exit 0, 1, 2 or 3
```

## Inputs, configuration and preflight

The options, where each lives and which one wins are in [feature-inventory.md](feature-inventory.md#analyze-flags).
The target, the ref and the checks below run on the merged values, and every error is a usage error that exits 2
before any request.

The subcommand names the provider: `analyze github` or `analyze gitlab`. `analyze` alone prints its help, and
`analyze <target>` is an error that names both subcommands.

A target is read in this order:

1. An `https://`, `http://` or `ssh://` URL names its host.
2. A git remote, `user@host:path` or `host:path` where the host has a dot, names its host.
3. Anything else is a path on github.com or gitlab.com: `owner/repo`, or `group/subgroup/project`. A GitLab group with
   a dot in its name stays a path. A path whose first segment is github.com, gitlab.com, a `*.ghe.com` host, a `www.`
   host, or has a port or a user, is an error that gives the URL to write.

A query, a fragment, the user and the password are dropped, so an error never shows a token. A browser URL with a
path after the project is refused.

Without a target, `internal/git` finds the clone from the working directory or one of its parents, linked worktrees
included, and reads its files with the standard library. It ignores `extensions`, so partial and sparse clones open. The
host is the one of `origin`. Nothing runs the `git` binary.

`analyze github --static` reads the same clone from disk: the `.yml` and `.yaml` files directly in
`.github/workflows` of the clone's root, uncommitted edits included. Symlinks are left out. It needs no token, sends
no request and skips the preflight, so imports and settings aren't read. It reads `origin` only to refuse a host of
the other provider, and a clone with no `origin` is an error. A target or `--ref` with `--static` is a usage error. The
run exits 0 or 1 like any other: the static run was asked for, so it isn't degraded. `analyze gitlab` has no
`--static`, because the server builds the pipeline by merging `include:`, `extends` and templates, and a
`.gitlab-ci.yml` can hold nothing but includes: read raw, it would look clean.

A host that is github.com, ends in `.ghe.com` or is gitlab.com, and belongs to the other subcommand, is an error that
names the right one: `analyze gitlab https://github.com/o/r` exits 2. Any other host is trusted. The API base follows
the host:

| Host | Provider | API |
|---|---|---|
| `github.com` | GitHub | `https://api.github.com` |
| `*.ghe.com` | GitHub Enterprise Cloud with data residency | `https://api.<host>` |
| another GitHub host | GitHub Enterprise Server | `https://<host>/api/v3` |
| any GitLab host | GitLab | `https://<host>/api/v4` |

The API is always called over https: an `http://` target only names the host, and a port in it is kept. A default port
(443, or 80 for `http://`) and an ssh port are dropped.

The token is `GITHUB_TOKEN`, then `GH_TOKEN`, on every GitHub host, and `GITLAB_TOKEN` on every GitLab host. v0's
`GH_ENTERPRISE_TOKEN` and the `gh auth login` credential aren't read.

`--ref` takes a branch, a tag or a commit SHA. Empty means the repository's default branch, or `HEAD` without a target.
The preflight resolves it to a commit once (`GET /repos/{o}/{r}/commits/{ref}` on GitHub,
`GET /projects/:id/repository/commits/:ref` on GitLab), so an annotated tag gives the commit it points to. The providers
read that commit.

Usage errors, besides a malformed target and a host of the other provider:

- an unknown name in `--controls` or `--skip-controls`, a check given as a control, or both flags together;
- a `min_score` that isn't a whole number from 0 to 100.

Preflight checks only what the options need, with cheap API calls, and exits 2 naming what is missing:

- a token is set for the host;
- the token can read the repository;
- the ref exists;
- platform mode: an OIDC id-token is present.

The rights that the settings need aren't a preflight check: see [Settings](#settings). A local static run needs no
token and no network.

## Source and static analysis

A remote repository is read through the provider's API, at one commit, and never cloned
([ADR 0004](adr/0004-read-a-branch-at-one-commit.md)):

- GitHub: one GraphQL query returns the commit and the workflow files. REST only reads a blob that GraphQL truncates,
  and what GraphQL has no field for.
- GitLab: three REST calls through client-go, for the default branch, the commit and `.gitlab-ci.yml`. The files of
  `include:local` are fetched too, level by level.
- A project referenced many times at the same ref is read once per run.

Each provider expands its own document (GitLab's `extends`, `default`, `!reference` and anchors, GitHub's matrix
images), keeps the file and line of every node, and records the imports for the resolve phase. A node whose shape is
wrong gives a warning and is left out ([ADR 0005](adr/0005-leave-out-what-the-model-cannot-read.md)).

## Resolve

A run resolves every level. An import that the token can't read, or that no longer exists, is recorded as unresolved,
so a policy can tell "not fetched" from "absent", and the run lists it as "not run".

On GitHub, actions and reusable workflows are fetched level by level, until nothing is left.
Each level is one GraphQL query with an aliased field per repository and ref. Each repository and ref is fetched once
per run, and a cycle stops. Past 100 of them, as today, the rest stays unresolved and the run is degraded. Each fetched
file keeps its origin and level.

On GitLab, the server merges the includes: the `ciConfig` GraphQL query takes the CI file and returns the merged
configuration. One more call per top-level include tells which jobs it brought, so a finding in an include is told
apart from one in the project's own files.

## Settings

There is no `--sanity` switch. A run reads the settings that git doesn't carry whenever an enabled check needs them:

- GitHub: branch and tag protection, rulesets, repository and workflow permission settings, environments and their
  protection rules, and which workflows are disabled.
- GitLab: protected branches and tags, merge request approval rules and settings, project settings and members, CI/CD
  variables, and the security policy project.

The "not run" list and `plumber doctor` come with the steps that read settings. When the token lacks the right for a
read, or the call fails, each check that needed it is "not run". The run goes on
and ends with exit 3 (degraded). A "not run" check doesn't change the score. At the end, `analyze` prints a list on
stderr:

```
WRN degraded: 3 checks not run
  branch_protection.default_branch   missing right
  branch_protection.rulesets         missing right
  environments.protection_rules      call failed (502)
Run "plumber doctor github owner/repo" for the missing rights.
```

`plumber doctor` takes the same subcommand, target and `.plumber.yaml` as `analyze` and checks the whole setup, one line per item:

1. the configuration loads and is valid;
2. a token is set for the host;
3. the token can read the repository;
4. for each enabled check that reads settings, the token can make those reads. If not, the line names the missing right
   and the `enabled: false` key that turns the check off.

It exits 0 when all is ok, 2 when `analyze` would fail, and 3 when only some checks couldn't run.

## Evaluation, score, outputs and exit code

The `--controls` and `--skip-controls` flags filter the list of controls, and one evaluation runs them all
([Policies](project-structure.md#policies)). A check that needs imports or settings says "not run" when it couldn't
read them, never "passed". Links, fingerprints and dismissals are added to the findings after the evaluation.

Next to the overall score, a run has three more:

- Static: findings in the repository's own files.
- Depth: findings in imported material.
- Settings: findings about the settings.

A finding counts in the score of the file it is in, whatever its control: a forbidden image tag counts in Static in
`.gitlab-ci.yml`, and in Depth in an included template. The score of a stage that wasn't read isn't computed. Score
push, the badge, the platform and `plumberScore` keep reading the overall score. `--min-score` and the `min_score` key
gate on the overall score, in points from 0 to 100 (`80`). The stage scores have no gate. With no `min_score`, a run
needs 100 points, as today.

## Behaviors kept from today's CLI

Each analyze step checks these against the old code:

- The order of the exit gate: degraded 3, blocking platform verdict 1, score gate 1, platform token error 2,
  otherwise 0. Other errors exit 2 (`cmd/root.go:60`, `finalizeRun` in `cmd/analyze_shared.go`).
- Platform mode pushes before it writes the outputs; a standalone run writes first (`continueRun`
  in `cmd/analyze_shared.go`).
- A degraded run still writes every output, stamped as degraded.

## Behaviors that change

[feature-inventory.md](feature-inventory.md#what-changes-for-users) lists what changes for users.
