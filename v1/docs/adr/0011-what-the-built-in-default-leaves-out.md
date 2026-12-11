# What the built-in default leaves out

The built-in configuration has the values of the old CLI's `defaultConfig/.plumber.yaml`, with
two deliberate gaps.

It sets no score gate. A run with no gate needs 100 points, but `analyze` applies that. A `min_points`
in the default would also gate a run that sets only `min_score`.

The mise checks are off, and a file that has a `mise` section must say `enabled` there and in each of
its checks. The old CLI turned on a check that didn't say. With a default that is off, staying silent
would turn it off without warning, so it is an error. `mise.sources` and `mise.tasks` are off in the
default because no list of trusted tools or required tasks fits every repository. The GitHub and GitLab
controls need no `enabled` in the file: each one is on in the default, and a check that is off there
stays off until the file turns it on ([ADR 0013](0013-one-control-per-topic.md)).

Some mise lists are pointers (`trusted_provenance`, `trusted_registries`), because an absent list and
an empty one differ: absent means the built-in list or no check, and empty trusts nothing.

`Default` returns new values on every call, so a caller can change them.
