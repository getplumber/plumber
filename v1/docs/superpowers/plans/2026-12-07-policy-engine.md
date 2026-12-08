# One policy call per analyzer: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Each analyzer builds its provider's schema (all controls, or only the `--controls`
ones), then runs every selected control in one OPA evaluation of `data.plumber.deny`.

**Architecture:** `internal/schema/{github,gitlab}` hold the typed controls, their defaults, and
the name/path table used for selection. `internal/policy` holds the embedded Rego and `Eval`.
`plumber.rego` walks `input.<provider>.<group>.<control>` and calls the matching policy with
`input.config`. `internal/control` is deleted.

**Tech Stack:** Go (version of `go.mod`), OPA v1.21.2 (`v1/rego`, `v1/ast`), Regal, testify.

**Spec:** `v1/docs/superpowers/specs/2026-12-07-policy-engine-design.md`

## Global Constraints

- Every path is under `v1/`, except `.github/workflows/v1.yml` (a release/v1 file). go.mod and
  go.sum don't change.
- Nothing is committed. There are no commit steps.
- Before writing each Go file, run
  `sh .agents/skills/use-modern-go/scripts/run-tool.sh list --file-path <file.go>` from the
  repository root, and follow it.
- Tests are table-driven, one test per function, named `TestFunc` or `TestTypeMethod`. Each test
  has a local `type want struct{…}`, a row field `want want`, and
  `error assert.ErrorAssertionFunc` called as `tt.want.error(t, err)`. Use testify `assert` for
  checks and `require` for setup. Every package stays at 80% coverage or more.
- `make lint` prints `0 issues.`. Each `//nolint` or `# regal ignore:` names one rule and says
  why.
- `make test-rego` stays at 100%.
- Reports don't change:
  - findings keep `control: containerImageMustNotUseForbiddenTags`;
  - `finding.Sort` order;
  - the error text `unknown control names: <names> (valid: <names>)`.
- `internal/control/` is untracked, so moves use plain `mv`, not `git mv`.
- Run the humanizer on doc edits.

## Review Focus

1. **`--controls x,containerImageMustNotUseForbiddenTags,x`.** Expect one error that names `x`
   once and lists the provider's controls. Tested by Task 1, `TestSelect` row
   `unknown and duplicate`.
2. **A schema path with no Rego policy behind it.** `data[...]` is undefined, so the control would
   silently find nothing. Expect a failing test. Tested by Task 3, `TestPolicies`.
3. **A repository with no workflow, or an empty CI config.** Expect one `Eval`, no findings and
   no error. Tested by Task 3, `TestEval` row `empty document`.
4. **A GitHub document evaluated with a GitLab schema.** Expect no findings and no error. Tested
   by Task 2, `test_other_provider_schema`.
5. **Mutation.** `Select` must not alias `Default()`'s slices across calls: changing the `Tags` of
   one result must not change the next `Default()`. Tested by Task 1, `TestSelect` row
   `result is independent`.

---

### Task 1: The provider schemas

**Files:**
- Modify: `internal/schema/plumber.go`, `internal/schema/github/github.go`,
  `internal/schema/github/container.go`, `internal/schema/gitlab/gitlab.go`,
  `internal/schema/gitlab/container.go`
- Create: `internal/schema/github/controls.go`, `internal/schema/gitlab/controls.go`, and a
  `_test.go` next to each Go file

**Interfaces (GitHub shown; GitLab is identical with `Gitlab`):**
- `Container.ImageMustNotUseForbiddenTags *ImageMustNotUseForbiddenTags` with the JSON tag
  `image_must_not_use_forbidden_tags,omitempty`.
- `ImageMustNotUseForbiddenTags{Tags []string \`json:"tags"\`; MustBePinnedByDigest bool \`json:"must_be_pinned_by_digest"\`}`.
- `Github.Container` takes the JSON tag `container,omitzero`, so a schema with no controls
  marshals to `{}`.
- `Default() *Github`: tags `latest, dev, development, staging, main, master`, pinned `true`. It
  returns a new value on every call.
- In `controls.go`:
  - `type control struct{ name, path string; copy func(dst, src *Github) }`;
  - `var controls = []control{{"containerImageMustNotUseForbiddenTags", "container.image_must_not_use_forbidden_tags", …}}`.
- `func Select(names []string) (*Github, error)`:
  - empty names returns `Default()`;
  - otherwise it returns `&Github{}` with each named control copied from a fresh `Default()`;
  - unknown names give `unknown control names: a, b (valid: x)`, with each unknown name once, in
    the order given, and the valid names sorted.
- `func Name(path string) string`: the CLI name for a path, or `path` itself when it is unknown.
- `func Paths() []string`: every control path, sorted (for Task 3's policy check).
- Every exported identifier gets a doc comment, and the files are gofmt'd.

- [ ] **Step 1: Write the failing tests.**
  - `TestDefault` checks the values above, and that two calls return distinct `Tags` slices.
  - `TestSelect` rows:
    - `empty` gives `Default()`;
    - `one` gives the control set and nothing else;
    - `duplicates` gives the same as `one`;
    - `unknown and duplicate` (`x, containerImageMustNotUseForbiddenTags, x`) errors with
      `unknown control names: x (valid: containerImageMustNotUseForbiddenTags)`;
    - `result is independent`: append to the result's `Tags`, then `Default()` is unchanged.
  - `TestName` rows: a known path gives its CLI name; an unknown path is returned as is.
  - `TestPaths` gives `[container.image_must_not_use_forbidden_tags]`.
  - `TestPlumber` (in `internal/schema`): marshal `Plumber{Github: github.Default()}` and get
    `{"github":{"container":{"image_must_not_use_forbidden_tags":{"tags":[…],"must_be_pinned_by_digest":true}}}}`.
    `Plumber{Github: &github.Github{}}` gives `{"github":{}}`.
- [ ] **Step 2:** Run `go test ./internal/schema/...`. It fails.
- [ ] **Step 3:** Implement the interfaces above.
- [ ] **Step 4:** Run `go test -cover ./internal/schema/...`. It passes, with every package at
  80% or more.

### Task 2: The Rego, moved, with `plumber.rego`

**Files:**
- Move `internal/control/policies` to `internal/policy/policies`.
- Move `github/container_image_must_not_use_forbidden_tags` to
  `github/container/image_must_not_use_forbidden_tags`, and the GitLab one the same way.
  Rename their packages to `github.container.image_must_not_use_forbidden_tags` and
  `gitlab.container.image_must_not_use_forbidden_tags`, along with their tests' packages and
  imports.
- Modify:
  - `lib/images/images.rego` and its test, and `schemas/github.json` and `schemas/gitlab.json`:
    the config key `containerImagesMustBePinnedByDigest` becomes `must_be_pinned_by_digest`.
    `exemptImages` stays as is until the config step.
  - Both `testdata/inputs.yaml`, for the same key.
  - `Makefile`: `POLICIES := internal/policy/policies` and its comment.
  - `../.github/workflows/v1.yml:149`: the path.
- Create `plumber/plumber.rego`, `plumber/plumber_test.rego` and `plumber/testdata/inputs.yaml`.

**Interfaces:**
- Produces the query `data.plumber.deny`. Its input is the provider document plus the
  `schema.Plumber` keys. Each finding is the policy's finding plus
  `"control": "<group>.<control>"`.

- [ ] **Step 1: Write the failing tests** in `plumber_test.rego` (package `plumber_test`):
  - `test_one_control`: a GitHub doc with `node:latest` on line 9 and
    `github.container.image_must_not_use_forbidden_tags` set to tags `["latest"]`, pinned false,
    gives one `ISSUE-102` with control `container.image_must_not_use_forbidden_tags`.
  - `test_no_controls`: the same doc with `github: {}` gives `deny == set()`.
  - `test_gitlab`: a GitLab doc with `image: node:latest` and the GitLab schema gives one
    `ISSUE-102`.
  - `test_other_provider_schema`: the GitHub doc with only a `gitlab` schema gives
    `deny == set()`.
  - `test_config_reaches_policy`: tags `[]`, pinned true, gives one `ISSUE-103`.
- [ ] **Step 2:** Do the moves and renames, then run `make test-rego`. The plumber tests fail and
  the moved ones pass.
- [ ] **Step 3:** Write `plumber.rego` as in the spec, with a `# METADATA` title, description and
  `entrypoint: true`. Add the `# regal ignore:with-outside-test-context` with its reason.
- [ ] **Step 4:** `make test-rego` passes at 100% and `make lint-rego` is clean.

### Task 3: The engine, `internal/policy`

**Files:**
- Create: `internal/policy/policy.go` and `internal/policy/policy_test.go`.
- Delete: `internal/control/` (Go files and tests, once the policies have moved).

**Interfaces:**
- Consumes `data.plumber.deny` (Task 2) and `github.Paths`/`gitlab.Paths` (Task 1, tests only).
- `func Eval(ctx context.Context, input any) ([]finding.Finding, error)`:
  - one `Eval` of the query on the compiled policies;
  - returns the findings unsorted, with `Control` set to the schema path.
- Kept from `control.go`: `compile(fsys fs.FS)`, the `compiler` once, `policyInput(input any)`
  (it no longer adds `config`), and `findings(rs)` (no per-control loop).
- Removed: `Provider`, `Controls`, `Select`, `Run`, `RunAll`, `snakeCase` and the `defaults`
  maps.

- [ ] **Step 1: Write the failing tests.** Move `TestCompile`, `TestPolicyInput` and
  `TestFindings` from `control_test.go`, adapted.
  - `TestEval` rows:
    - `github forbidden tag` gives `ISSUE-102` and `ISSUE-103` with control
      `container.image_must_not_use_forbidden_tags`;
    - `gitlab` gives its findings;
    - `empty document` (`{"workflows": [], "github": {}}`) gives no findings and a nil error;
    - `not an object` (`[]int{1}`) errors with `the policy input is not an object`.
  - `TestPolicies` rows `github` and `gitlab`: each path of `<provider>.Paths()` has a compiled
    module `data.<provider>.<path>` that defines `deny`.
- [ ] **Step 2:** Run `go test ./internal/policy`. It fails.
- [ ] **Step 3:** Implement the interfaces, then delete `internal/control/`.
- [ ] **Step 4:** Run `go test -cover ./internal/policy`. It passes at 80% or more.

### Task 4: The analyzers

**Files:**
- Modify: `internal/provider/github/analyzer.go:45-73`, `internal/provider/gitlab/analyzer.go:42-71`,
  and both `analyzer_test.go`.

**Interfaces:**
- Consumes `github.Select` and `github.Name` (aliased as `schemagithub`, because the package
  names clash), `schema.Plumber` and `policy.Eval`.
- `Run` follows these steps:
  1. `Select(a.controls)`;
  2. the token check;
  3. the fetch;
  4. `Load`;
  5. the warnings;
  6. `policy.Eval(ctx, struct{ *Input; schema.Plumber }{in, schema.Plumber{Github: s}})`;
  7. set `f.Control = Name(f.Control)` on each finding;
  8. `finding.Sort`.

  Its doc comment lists the four steps of the spec.

- [ ] **Step 1: Update the tests.**
  - `control.ContainerImageMustNotUseForbiddenTags` becomes the literal
    `"containerImageMustNotUseForbiddenTags"`.
  - The `unknown control, before the token` row keeps its error and asserts the fake fetch was
    not called.
  - The findings rows still read `ISSUE-102:9`-style strings and control
    `containerImageMustNotUseForbiddenTags`.
- [ ] **Step 2:** Implement. Then `go test -race -count=1 -cover ./...` passes, every package at
  80% or more.

### Task 5: Docs and full verification

**Files:**
- Modify: `docs/project-structure.md` ("Policies"), `docs/analyze-flow.md`,
  `docs/new-features.md` (rows and line refs), `AGENTS.md` (the layout: `internal/schema/`,
  `internal/policy/` with `policies/plumber/`, and `internal/control/` removed),
  `internal/tools/goldendiff/notes.go` (only if its wording names `internal/control`).

- [ ] **Step 1:** Edit the docs and run the humanizer on each edit.
- [ ] **Step 2:** `make lint` gives `0 issues.` and Regal is clean. `make test-rego` passes at
  100%.
- [ ] **Step 3:** `make test-integration` gives `ok` for both suites. `git status test/` shows
  no golden change. If one changes, read its diff, add its note, and run `make golden-diff`.
- [ ] **Step 4:** Report the `make test-integration` output to the user, and suggest
  `! GITHUB_TOKEN=$(gh auth token) make test-e2e-v1-github` and the GitLab target, because the
  e2e goldens must not change.
