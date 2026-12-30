---
name: add-check
description: Use when adding a check or an issue code to v1/, or moving a control's checks to Go-built inputs.
---

# Add a check

Follow [add-a-check.md](../../../v1/docs/add-a-check.md) step by step. It has the place of every file, a full example and the test
that fails when a step is missing. The rules for policies are in [architecture.md](../../../v1/docs/architecture.md#policies).

An agent also does this:

- Write the Go under the go-style skill.
- Read an existing check of the same analyzer before you write one, Go side and policy.
- When `glob.match` would read a pattern differently from the old CLI, Go gives the policy the pattern and its regular
  expression, as in `gitlab/ci/runners/authorized_runners.go`.
- A decision that several policies of one control share goes in `policies/<block>/<group>/<control>/<name>/`, which isn't a
  check.
- Read each golden you write with `-update`: every finding must be one you can explain from the input files.

Done when the four commands of [step 8](../../../v1/docs/add-a-check.md#8-check-everything) pass, Rego is at 100% and lint says
`0 issues.`
