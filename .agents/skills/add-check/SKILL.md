---
name: add-check
description: Use when adding a check or an issue code to v1/, or moving a control's checks to Go-built inputs.
---

# Add a check

A check is Go and a policy, and the policy is the source of truth. The Go side says what the check reads and changes
the data; the policy reads that data and the settings, and decides every finding ([ADR 0021](../../../v1/docs/decisions/0021-checks-declare-their-needs-and-build-their-input.md)).
A reader opens one Go function and one short policy and sees what makes the check fail.

Write the Go under the go-style skill. Run the commands from `v1/`.

## Steps

1. **Configuration.** In `internal/config/<block>/<group>/<control>.go`, such as `gitlab/ci/image.go` (mise has no group:
   `mise/lockfile.go`), its settings and its default. Types that both providers use go in `internal/config/setting/`.
   Its issue codes and their texts go at the same path in `internal/catalog/`, such as `gitlab/ci/image.go`, or in
   `internal/catalog/` itself when both providers have the check. `Fix` is one short line that says what to change, at most 90 characters and with no final period: the text report prints it under the finding. `OWASP` and `CWE` are its labels: every code that isn't a convention has an `OWASP` one, `CWE` stays empty when none fits, and a new id gets its official name in `internal/catalog/label.go` ([ADR 0025](../../../v1/docs/decisions/0025-labels-name-a-problem-they-dont-rank-it.md)). `Setting` names the block that turns a code on. `Convention: true` marks a rule the team chose, which never changes the letter of the score ([ADR 0024](../../../v1/docs/decisions/0024-the-score-comes-from-the-attack-paths.md)). A new code takes the next number of
   its control, such as `GL-CI-IMAGE-4`, and no `OldCode`. It goes in the frozen list of `internal/catalog/builtin/builtin_test.go`;
   an existing one never changes ([ADR 0014](../../../v1/docs/decisions/0014-issue-codes-live-in-go.md)). Add its keys to
   `docs/config-reference.md`.
2. **Needs.** Pick the needs it reads from the analyzer's set (`pipeline`, `variables`, `scripts`, `workflows`…). Mark one
   `check.Optional` when the check copes without it. A new need is declared in the analyzer's `need` package, and its read goes in the analyzer's `needs.go`, with the field of `document.Document` it fills. The read itself sits in a file of its own, such as `gitlab/variables.go`, so `Run` never changes.
3. **Input.** In the analyzer's package for the control, one file per check, such as
   `internal/analyzer/gitlab/ci/image/forbidden_tags.go`, write an exported constructor:
   `check.New(name, policyPackage, cfg, func(doc *document.Document) (any, error) {…}).WithNeeds(need.X…)`. The func does every piece of
   data work: picking nodes, resolving variables, parsing references, folding names, applying defaults. It never reads a
   setting to decide: it passes the settings under `config`, folded into the same form as the data when needed (the
   patterns of `exempt_images`). A glob the policy can't give to `glob.match` as the old CLI reads it goes with its
   regular expression, as in `gitlab/ci/runners/authorized_runners.go`. Data it can't resolve stays in, flagged (`resolved: false`), for the policy to decide. The input is a typed struct or map
   with non-nil slices, each item carrying the file and line a finding reports. Data work both providers need goes
   in `internal/analyzer/shared/`, such as `image.ForbiddenTagsInput`.
4. **Wire it.** Add the check to its `check.NewControl` line in the analyzer's `controls.go`, such as
   `image.ForbiddenTags(c.ForbiddenTags)`. When the check starts an attack path, it's also in the `Checks` of the analyzer's
   `attack` package, or in `PathChecks` for mise.
5. **Policy.** `internal/policy/policies/<block>/<group>/<control>/<check>/policy.rego`, package named after the path. A check
   both providers have gets a policy in each, with its own `deny` rules; the decisions both share go once in
   `policies/lib/<control>/`, as functions that only compare. Decisions that several policies of one control share go
   in `policies/<block>/<group>/<control>/<name>/`, which isn't a check. Each `deny` rule has `# METADATA` with a title, a description and
   `entrypoint: true`, and returns `{code, file, line, message}`. Rules hold every decision: matching the
   settings, exemptions, what is left out. Data work found here, like parsing or folding a name, goes back to step 3.
6. **Tests.** `policy_test.rego` beside it is table-driven, like Go: a `cases` object keyed by name, and
   `test_deny[name] if { some name, tc in cases; … }`, so `opa test` names a failing row. One case raises each code,
   one raises none. Go tests cover the input func.
7. **Check.** `make -C v1 test-rego`, `go test -cover ./...`, `make -C v1 test-integration`, `make -C v1 lint`. Done
   when Rego is at 100%, the registry test finds a check for every policy, the catalog test finds every code, and
   lint says `0 issues.`
