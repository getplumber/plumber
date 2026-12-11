# The `analyze` flow

The design of the rewritten `plumber analyze`, for steps 9 to 13 of the
[rewrite order](project-structure.md#rewrite-order). Built so far: reading the CI files of a remote repository,
parsing them and running the controls.

A run has five stages before the evaluation:

1. Preflight: the token is set and has the rights the options need.
2. Source: the files of a local clone, or of a remote repository through the provider's API.
3. Static analysis of the workflows or of `.gitlab-ci.yml`.
4. Resolve, with `--resolve-depth=N` or `max`: the imported actions, reusable workflows, includes and components.
5. Sanity, with `--sanity`: the project settings, such as branch protection.

The CLI is static by default. The Action and the component will turn on stages 4 and 5, so a run in CI reads what
today's CLI reads. The options can also be set in the `analyze:` section of `.plumber.yaml`
([Configuration](project-structure.md#configuration)).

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

    U->>M: plumber analyze [target] [flags]
    M->>A: run root command
    A->>A: read flags, then PLUMBER_ANALYZE_* env
    A->>C: Load(.plumber.yaml)
    C-->>A: config or validation error
    A->>PF: Check(target, options, config)
    PF-->>A: ok or what is missing
    A->>P: Source(target, ref)
    P-->>A: repository tree
    A->>P: Parse()
    P-->>A: provider document
    opt resolve-depth above 0
        A->>P: Resolve(document, depth)
    end
    opt sanity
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

A score gate on a stage that is off, such as `--min-score sanity=A` without `--sanity`, is a usage error, like any
invalid or conflicting input. It exits 2 before any request. With no target, the run takes the remote and `HEAD` of
the working directory's clone.

Preflight checks only what the chosen options need, with cheap API calls, and exits 2 naming the token or right that
is missing:

- a remote target: the token can read the repository
- `--sanity`: Administration read on the repository on GitHub; on GitLab, the `read_api` scope and the Maintainer
  role. `personal_access_tokens/self` gives the scopes of a GitLab token.
- platform mode: an OIDC id-token is present

A local static run needs no token and no network.

## Source and static analysis

[Repository access](project-structure.md#repository-access) describes how a remote repository is read. On GitLab, the
files of `include:local` are fetched too, level by level. Each provider expands its own document (GitLab's `extends`,
`default`, `!reference` and anchors, GitHub's matrix images), keeps the file and line of every node, and records the
imports for the resolve stage. A node whose shape is wrong gives a warning and is left out
([ADR 0005](adr/0005-leave-out-what-the-model-cannot-read.md)).

## Resolve

The default depth is 0. An import that isn't fetched is recorded as unresolved, so a policy can tell "not fetched"
from "absent".

On GitHub, actions and reusable workflows are fetched level by level, down to N, or until nothing is left with `max`.
Each level is one GraphQL query with an aliased field per repository and ref. Each repository and ref is fetched once
per run, and a cycle stops. Past 100 of them, as today, the rest stays unresolved and the run is degraded. Each fetched
file keeps its origin and level.

On GitLab, the server merges the includes: the `ciConfig` GraphQL query takes the CI file and returns the merged
configuration. One more call per top-level include tells which jobs it brought, so a finding in an include is told
apart from one in the project's own files. GitLab can't merge partway, so any other number runs as `max`, with a
warning.

## Sanity

`--sanity` adds the settings that git doesn't carry to the document:

- GitHub: branch and tag protection, rulesets, repository and workflow permission settings, environments and their
  protection rules, and which workflows are disabled. Without `--sanity`, every workflow file is analyzed, and the run
  says that their state is unknown.
- GitLab: protected branches and tags, merge request approval rules and settings, project settings and members, CI/CD
  variables, and the security policy project.

When a call fails, its setting is marked unknown and the run is degraded.

## Evaluation, score, outputs and exit code

The `--controls`, `--skip-controls` and `--no-controls` flags filter the list of controls, and one evaluation runs them
all ([Policies](project-structure.md#policies)). A check that needs imports or settings says "not run" when its stage
was off, never "passed". Links, fingerprints and dismissals are added to the findings after the evaluation.

Next to the overall score, a run has three more:

- Static: findings in the repository's own files.
- Depth: findings in imported material.
- Sanity: findings about the settings.

A finding counts in the score of the file it is in, whatever its control: a forbidden image tag counts in Static in
`.gitlab-ci.yml`, and in Depth in an included template. The score of a stage that was off isn't computed. Score push, the
badge, the platform and `plumberScore` keep reading the overall score. `--min-score` and the `min_score` key gate on the
overall score (`A`) or on each stage (`static=A,depth=C,sanity=A`). With neither `min_points` nor `min_score`, a run needs
100 points, as today.

The attack paths may be simpler to find on a graph of the repository than in the provider's document. A draft of such a
graph was dropped. Think of it again if a policy has to rebuild a graph in Rego, as today's
`policies/situation/situation.rego` does.

## Behaviors kept from today's CLI

Each analyze step checks these against the old code:

- The order of the exit gate: degraded 3, blocking platform verdict 1, `--fail-warnings` 3, score
  gate 1, platform token error 2, otherwise 0. Other errors exit 2 (`cmd/root.go:60`,
  `finalizeRun` in `cmd/analyze_shared.go`).
- A flag wins over its `PLUMBER_ANALYZE_*` variable (`envKeys` in `cmd/analyze_gitlab.go:631`).
- Platform mode pushes before it writes the outputs; a standalone run writes first (`continueRun`
  in `cmd/analyze_shared.go`).
- A degraded run still writes every output, stamped as degraded.

## Behaviors that change

[feature-inventory.md](feature-inventory.md#what-changes-for-users) lists what changes for users.
