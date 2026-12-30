# What the built-in default leaves out

The built-in configuration has the values of the old CLI's `defaultConfig/.plumber.yaml` for the checks that the old CLI
has, with three deliberate differences. `gitlab.project.variables.protected` is on, because the attack paths need it
([ADR 0023](0023-attack-paths-start-from-findings.md)). The two others are gaps.

It sets no score gate. A run with no gate needs 100 points, but `analyze` applies that. A `min_score`
in the default would be a gate that nobody wrote.

The `mise` block is off, and a file that has one must say `enabled` there. The old CLI turned on a block
that didn't say. With a default that is off, staying silent would turn it off without warning, so it is
an error. Its controls need no `enabled` in the file, like those of GitHub and GitLab: each one is on in
the default, and a check that is off there stays off until the file turns it on ([ADR 0013](0013-one-control-per-topic.md)).

The checks of `mise.sources` and `mise.tasks` are off because no list of trusted tools or required tasks
fits every repository. An empty list of trusted values trusts nothing.

`Default` returns new values on every call, so a caller can change them.
