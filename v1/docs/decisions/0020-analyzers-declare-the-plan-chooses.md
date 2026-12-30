# Analyzers declare, the plan chooses

`internal/analyzer/registry` builds every analyzer from the loaded configuration, each with its own block of
`.plumber.yaml`, the way golangci-lint's `lintersdb` builds its linters. `analyze` calls `registry.Build` once after the
configuration is loaded. `explain` doesn't use it: it reads the catalog ([ADR 0014](0014-issue-codes-live-in-go.md)).
Adding an analyzer means one more line in `Build` and nothing in `analyze`. It also needs its block in
`internal/config`, its controls in `internal/catalog/builtin`, and its name in the `--providers` list of
`config generate`.

An analyzer doesn't decide whether it runs. Its name is its block, and it declares:

- `Provider()`: the forge it runs on, `github` or `gitlab`, or nothing for any forge, like `mise`;
- `Markers()`: the files whose presence means it applies offline. The `gitlab` marker is its CI file, taken
  from `gitlab.ci.file`. An analyzer with no marker, like `mise`, applies offline when one of its checks is on:
  `mise.config.required` reports a repository with no mise file, and a config can sit in any folder;
- `Flags()`: its own flags, each with the configuration key it binds and its usage. `--ci-file` is a flag of
  `gitlab`. A flag that works offline only says why, and a remote run that sets it is a usage error;
- `Controls()`: its controls, each check with the needs it reads ([ADR 0021](0021-checks-declare-their-needs-and-build-their-input.md)).

`plan.New` picks the analyzers of a run in one place, from these declarations and the run's input, and then the
controls. Offline, it leaves out the checks with a required need that only the provider gives, and logs them, and the
run's exit code doesn't change. The plan clones the paths of the needs of its controls, so a run whose controls need no
file of the repository clones nothing.

`registry.Flags` reads the flags on the built-in default, so `analyze` adds them before any configuration is loaded.

The first version had an `Applies(input)` method on each analyzer, an `Input.On(name)` helper to compare the forge name,
and the list of analyzers in `analyze`, which also declared `--ci-file`, rejected it on a remote run and named
`.gitlab-ci.yml` when there was nothing to analyze. Each new analyzer would have copied the same `Applies`, and each
analyzer flag would have touched the command. The code of `analyze` names no analyzer. It names GitHub and GitLab only
to find and open the provider. "nothing to analyze" lists each analyzer with its first marker, or says that no check is
turned on when it has none.

`analyzer.Evaluate` only logs the problems of a document, builds the input of each check and runs its policy. Offline,
the plan logs what each check can't do, from its offline notices, and an analyzer logs the files it can't read in its
own `Run`.
