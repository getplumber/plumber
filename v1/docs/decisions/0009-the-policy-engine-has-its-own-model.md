# The policy engine has its own model

`analyzer.Evaluate` runs a list of `check.Control`, a name and the checks to run
([ADR 0013](0013-one-control-per-topic.md)). A check has a name, a policy, its needs and a function that builds its
input. `internal/policy`, the engine, evaluates one policy on one input. Each analyzer's `controls.go` maps its section
of `.plumber.yaml` to that list, so the file can change without reaching the Rego. The engine imports
`internal/catalog/builtin` only to look up an issue code ([ADR 0014](0014-issue-codes-live-in-go.md)), never the
settings. A check gets its line in `controls.go` when its policy is written, and `TestBuildMatchesPolicies` checks that
the two match: a check left out would never run, and one without a policy would find nothing.

`check.NewControl` leaves out the checks that are off. It asks each config, through the
`check.Config` interface that `setting.Toggle` implements, so a line of `controls.go` can't pair a
check with another one's `enabled`. A control that is off, or whose checks all are, stays in the list
with no check, so that `--controls` can say it is turned off instead of unknown. Each check builds its
own input in Go and is evaluated by its own policy
([ADR 0021](0021-checks-declare-their-needs-and-build-their-input.md)). A check whose policy is missing
fails the run, because it could only find nothing and look like a clean run. A built-in function that fails, such as
`glob.match` on an invalid pattern, stops the run too (`StrictBuiltinErrors`): OPA would otherwise treat the rule as
not met. So `internal/config` refuses an invalid pattern of `.plumber.yaml` when it loads the file, and the analyzers
or the policies escape or leave out the ones GitHub, GitLab or the repository gives.

`go:embed` can't leave out the `_test.rego` files next to each policy, so they are in the binary and
`compile` skips them.
