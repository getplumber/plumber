# One control per topic

A control is a topic of the CI configuration, such as `gitlab.ci.image`, and it holds named checks, such as
`forbidden_tags`. The old CLI has one control per check, 27 on GitLab and 28 on GitHub, with names such as
`pipelineMustNotUseDockerInDocker`. v1 has 12 controls on GitHub, 15 on GitLab and 5 for mise, which a user can learn
and type after `--controls`.

Each check has its own `enabled` and its own settings. Two other designs were dropped. With settings only, each check
would turn off in its own way, and the 7 checks of `gitlab.ci.include` would share one flat list of keys. With checks
skipped by issue code, a user would have to look the codes up to read their own file.

A check runs when its control and the check itself are both on. Every control is on in the built-in default, even when
all its checks are off, as in `gitlab.project.merge_request`. Turning on one check in the file is then enough to run it.
The `mise` block also has an `enabled` key, off in the default: its checks run only when the block is on too
([ADR 0011](0011-what-the-built-in-default-leaves-out.md)).

The GitLab controls are in two groups. `gitlab.ci` holds what the CI configuration says, one control per keyword or
notion of a CI file (`image`, `services`, `cache`, `script`, `variables`, `jobs`, `runners`, `include`, `run`), and
`gitlab.project` what the project's settings say. One flat list of controls was dropped: it mixed checks about images,
scripts and includes in one control, and `variables` could mean those of the CI file or those of the settings.

GitHub has the same two. `github.workflow` holds one control per keyword or notion of a workflow (`container`,
`services`, `env`, `run`, `jobs`, `runners`, `uses`, `secrets`, `triggers`, `permissions`, `syntax`), and
`github.repository` holds the settings.

mise has no group between its block and its controls: `config`, `lockfile`, `versions`, `sources` and `tasks`. One
control with 5 checks was dropped: a single lockfile check raised all the codes of `mise.lockfile`, so nobody could turn
off only its provenance part.

A group only sorts: it has no `enabled`, so on GitHub and GitLab, turning a check off takes one of two keys, its own or
its control's. For mise, the `enabled` of the block is a third.

`--controls` takes the full path of a control or of a group, `gitlab.ci.variables` or `gitlab.ci`. For mise, that is `mise.lockfile` or `mise`. A bare `variables`
is an error, since it would name both `gitlab.ci.variables` and `gitlab.project.variables`. It takes no check, so it can't run a single one. The report names the control, and
the issue code says which check raised the finding.
