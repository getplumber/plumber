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

A `CTRL-` id or an ISSUE code never changes or gets another meaning: the platform keys its data on
them. `pkg/config/catalog_test.go` holds the whole list. The five mise checks share `CTRL-1001`, because the
old CLI has one mise control.
