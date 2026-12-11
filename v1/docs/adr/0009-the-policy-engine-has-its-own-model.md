# The policy engine has its own model

The engine runs a list of `policy.Control`, a name and the checks to run, each with a name and a config
([ADR 0013](0013-one-control-per-topic.md)). Each provider's `controls.go` maps its section of
`.plumber.yaml` to that list, so the file can change without reaching the Rego. A check gets its line
there when its policy is written, and a test checks that the two match: a check left out would never
run, and one without a policy would find nothing.

`policy.NewControl` leaves out the checks that are off. A control that is off, or whose checks all are,
stays in the list with no check, so that `--controls` can say it is turned off instead of unknown.
`Eval` rejects an input with no document or no control, because it could only find nothing and look
like a clean run.

`plumber.rego` has one rule per provider. A single `data[provider]` lookup could reach `data.plumber`
itself, which OPA's compiler rejects as recursive.

`go:embed` can't leave out the `_test.rego` files and `testdata/` next to each policy, so they are in
the binary and `compile` skips them.
