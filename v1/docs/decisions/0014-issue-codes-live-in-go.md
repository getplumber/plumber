# Issue codes live in Go

`internal/config` describes every control and its issue codes: severity, title, description, remediation and
the role the score gives them. A policy returns the code and the facts of a finding, and
`internal/policy` checks that the catalog has it.

`explain` and the score read the codes without running a policy, so Go has to have them. A
copy in the Rego, as metadata or in each finding, would drift from it. The old CLI has both.

A policy still writes the code it raises. `TestPolicyCodesMatchCatalog` compares the codes written in
each policy, and in the functions it calls, with those of its setting, and fails when one side has a code the
other doesn't. A code the catalog doesn't know stops the run, because nothing would say if the finding is a weakness or
a convention ([ADR 0024](0024-the-score-comes-from-the-attack-paths.md)).

A control holds its issues directly. A level for the checks in between would need titles and descriptions that
repeat those of the issues. The `setting` of an issue names the check of `.plumber.yaml` that raises it
([ADR 0013](0013-one-control-per-topic.md)): `GL-CI-IMAGE-2` has `forbidden_tags`, in `gitlab.ci.image`.
`docs/config-reference.md` describes the checks.

An issue is in the file of its settings and default, so adding one means editing one file. The issues that GitHub
and GitLab share are described once, in `internal/config/control`, and each provider's control lists them
with its own codes. The texts aren't part of the `Config` type, so a file can't set them and `config view` doesn't print them.

A control is identified by its path in `.plumber.yaml`, such as `gitlab.ci.image`. The old CLI also gives each control a `CTRL-` id. v1 has
none: a number says neither what a control does nor which provider it belongs to.

mise counts as a provider in the catalog, because its settings have their own section in `.plumber.yaml`. Its
policies still run on GitHub and GitLab repositories.

A code is the provider, the group, the control and a number, such as `GL-CI-IMAGE-2` or `GH-WORKFLOW-CONTAINER-1`. The
numbers of each control start at 1. The old CLI has numbers alone, such as `ISSUE-102`, which don't say what is wrong,
and share one between GitHub and GitLab. The catalog keeps the old code of each issue as `oldCode`, only
to link the two: policies, findings and messages use the new one, and `explain ISSUE-102` names the new codes. A check
the old CLI doesn't have gets no old code.

A code never changes or gets another meaning, and a check that moves to another control keeps its code.
`internal/config/catalog_test.go` holds the whole list.
