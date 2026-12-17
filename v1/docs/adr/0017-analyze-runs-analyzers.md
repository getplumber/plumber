# Analyze runs analyzers

`plumber analyze [target]` runs a list of analyzers and merges their findings into one report and one score. An
analyzer checks one kind of configuration: `github-actions`, `gitlab-ci` and `mise` today, and the settings of each
provider in steps 10 and 11. The provider is the kind of forge the repository lives on, GitHub or GitLab. It reads
the files and sends the requests. Its kind picks the analyzers that run: `github-actions` on GitHub, `gitlab-ci` on
GitLab, `mise` on both ([ADR 0020](0020-analyzers-declare-the-plan-chooses.md)).

The first version had a subcommand per provider, `analyze github` and `analyze gitlab`, each with its own document
and policies. A repository on GitHub can also hold mise files, and later checks such as the settings ones read the
API without reading any file. With a subcommand per provider, each new kind of check would have needed its own
command or a copy in each subcommand, and its findings a second report. With analyzers, a new kind of check is one
more package under `internal/analyzer`, and its findings land in the same report.

The names follow from this:

- Packages and policies are grouped by provider, then by analyzer: `internal/analyzer/github/actions` and
  `internal/policy/policies/github/actions/`. `mise` has no provider.
- The blocks of `.plumber.yaml` stay `github`, `gitlab` and `mise`, so the files written for #724 still load. Each
  analyzer reads one block, and `--controls github.container` names a control by its block. A control named alone,
  `container`, runs in every analyzer that has it.
- The Rego input names the `analyzer`, and each finding carries it in the report.
- A code in the catalog lists the analyzers that raise it. The settings codes are listed under the analyzer of
  their block until the settings analyzers exist.

The provider comes from the host, then `--provider`, then the configuration file, as
[analyze-flow.md](../analyze-flow.md#inputs-configuration-and-preflight) says. `--offline` has no provider: each
analyzer whose files are in the working directory runs, so it works whatever the provider. The cost is that
`analyze owner/repo` alone can't tell GitHub from GitLab, and asks for `--provider`.
