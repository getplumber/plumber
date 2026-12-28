# One control per topic

A control is a topic of the CI configuration, such as `gitlab.ci.image`, and it holds named checks, such
as `forbidden_tags`. The old CLI has one control per check: 27 on each provider, with names such as
`pipelineMustNotUseDockerInDocker`. v1 has 12 controls on GitHub, 13 on GitLab and 5 for mise, which a user can learn
and type after `--controls`.

Each check has its own `enabled` and its own settings. Two other designs were
dropped. With settings only, each check would turn off in its own way, and the 6 checks of
`gitlab.ci.include` would share one flat list of keys. With checks skipped by issue code, a user would have to
look the codes up to read their own file.

A check runs when its control and the check itself are both on. Every control is on in the built-in
default, even when all its checks are off, as in `gitlab.project.merge_request`. Turning on one check in the
file is then enough to run it.

The GitLab controls are in two groups. `gitlab.ci` holds what the CI configuration says, one control per keyword or
notion of a CI file (`image`, `services`, `script`, `variables`, `jobs`, `runners`, `include`, `run`), and
`gitlab.project` what the project's settings say. They were 9 flat controls first. `gitlab.pipeline` mixed 11 checks
about images, scripts and includes, and `gitlab.variables` was about the settings while the variables of the CI file
were in `gitlab.pipeline`.

GitHub has the same two. `github.workflow` holds one control per keyword or notion of a workflow (`container`,
`services`, `env`, `run`, `jobs`, `runners`, `uses`, `secrets`, `triggers`, `permissions`, `syntax`), and
`github.repository` holds the settings.

mise has no group between its block and its controls: `config`, `lockfile`, `versions`, `sources` and `tasks`. They were 5
checks of one control first, and the lockfile check raised 11 codes, so nobody could turn off only its provenance part.

A group only sorts: it has no `enabled`, so turning a check off still takes one of two keys.

`--controls` takes the full path of a control or of a group, `gitlab.ci.variables` or `gitlab.ci`. For mise, that is `mise.lockfile` or `mise`. A bare `variables`
is an error, since it would name both `gitlab.ci.variables` and `gitlab.project.variables`. It takes no check, so it can't run a single one. The report names the control, and
the issue code says which check raised the finding.
