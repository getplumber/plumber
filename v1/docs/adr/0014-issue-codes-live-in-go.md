# ISSUE codes live in Go

`pkg/config` describes every check and its ISSUE codes: severity, title, description, remediation and
the role the score gives them. A policy returns the code and the facts of a finding, and
`internal/policy` adds the severity of that code.

`explain` and the score read the codes without running a policy, so Go has to have them. A
copy in the Rego, as metadata or in each finding, would drift from it. The old CLI has both.

A policy still writes the code it raises. `TestPolicyCodesMatchCatalog` compares the codes written in
the Rego with those of the checks that have a policy, and fails when one side has a code the other
doesn't. A policy may set a severity itself when a finding differs from its code's default. A code the
catalog doesn't know stops the run, because the finding would have no severity.

A check's description is in the file of its settings and default, so adding a check means editing one file.
The 9 checks that GitHub and GitLab share are described once, in `pkg/config/control`, and `config.NewCatalog`
works out the providers of each check. The description isn't part of the `Config` type, so a file can't set
it and `config view` doesn't print it.

A control is identified by its name, such as `container`, and a check by its path, such as
`container.forbidden_tags`. Both are the keys of `.plumber.yaml`. The old CLI also gives each control a
`CTRL-` id. v1 has none: a number says neither what a control does nor which provider it belongs to.

mise counts as a provider in the catalog, because its settings have their own section in `.plumber.yaml`. Its
checks still run on GitHub and GitLab repositories.

An ISSUE code never changes or gets another meaning. `pkg/config/catalog_test.go` holds the whole list.
