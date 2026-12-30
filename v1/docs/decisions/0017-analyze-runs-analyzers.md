# Analyze runs analyzers

`plumber analyze [target]` runs a list of analyzers and merges their findings into one report and one score. There
is one analyzer per block of `.plumber.yaml`, with the same name: `github`, `gitlab` and `mise`. The provider is the
kind of forge the repository lives on, GitHub or GitLab. It reads the files and sends the requests. Its kind picks
the analyzers that run: `github` on GitHub, `gitlab` on GitLab, `mise` on both
([ADR 0020](0020-analyzers-declare-the-plan-chooses.md)).

The first version had a subcommand per provider, `analyze github` and `analyze gitlab`, each with its own document
and policies. A repository on GitHub can also hold mise files, and the settings checks read the API without reading
any file. With a subcommand per provider, each new kind of check would have needed its own command or a copy in each
subcommand, and its findings a second report. With analyzers, a new forge or tool is one more package under
`internal/analyzer`, and its findings land in the same report.

The second version named an analyzer after a provider and a kind of file: `github-actions`, `gitlab-ci`, and later
`gitlab-settings` and `github-settings`. Readers had one more word to learn between the block and the control, and
`actions` was both an analyzer and a control of the `github` block. The only thing that set the settings apart was that
they read the API alone, and each check says that through its needs. Offline, a check that needs what only the provider
gives doesn't run, and the plan logs which ones ([ADR 0021](0021-checks-declare-their-needs-and-build-their-input.md)).

The names follow from this:

- Packages and policies are grouped by analyzer, group, then control: `internal/analyzer/github/workflow/container` and
  `internal/policy/policies/github/workflow/container/<check>/`. mise has no group. A check both providers have has a
  policy in each ([ADR 0021](0021-checks-declare-their-needs-and-build-their-input.md)).
- `--controls github.workflow.container` names a control by its path, which starts with its analyzer
  ([ADR 0013](0013-one-control-per-topic.md)).
- Each finding carries its analyzer in the report.
- A control in the catalog has its analyzer.

The provider comes from the host, then `--provider`, then the configuration file, as
[analyze-flow.md](../analyze-flow.md#inputs-configuration-and-preflight) says. `--offline` has no provider: each
analyzer whose files are in the working directory runs, and `mise` when one of its checks is on, so it works whatever
the provider. The cost is that `analyze owner/repo` can't tell GitHub from GitLab, and asks for `--provider` unless the
configuration file has only a `github` or only a `gitlab` block.
