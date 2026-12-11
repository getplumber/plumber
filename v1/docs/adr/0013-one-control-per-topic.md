# One control per topic

A control is a topic of the CI configuration, such as `container`, and it holds named checks, such as
`forbidden_tags`. The old CLI has one control per check: 27 on each provider, with names such as
`pipelineMustNotUseDockerInDocker`. v1 has 6 controls on GitHub and 9 on GitLab, which a user can learn
and type after `--controls`.

Each check has its own `enabled` and its own settings, as the mise checks do. Two other designs were
dropped. With settings only, each check would turn off in its own way, and the 11 checks of GitLab's
`pipeline` would share one flat list of keys. With checks skipped by ISSUE code, a user would have to
look the codes up to read their own file.

A check runs when its control and the check itself are both on. Every control is on in the built-in
default, even when all its checks are off, as in GitLab's `merge_request`. Turning on one check in the
file is then enough to run it.

`--controls` takes control names only, so it can't run a single check. The report names the control, and
the ISSUE code says which check raised the finding.
