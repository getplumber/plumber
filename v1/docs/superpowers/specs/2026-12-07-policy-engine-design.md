# One policy call per analyzer, driven by a provider schema

Status: approved (2026-12-07). Branch `feature/822-tracer-forbidden-tags-both-providers`,
uncommitted. Replaces the bundle version of this design (the bundle comes later).

## Why

Today `control.RunAll` calls `rego.New(...).Eval` once per control, on
`data.<provider>.<control>.deny` (`internal/control/control.go:123`). Each control's
configuration is an untyped `map[string]any`. `control.Select` checks the requested names against
the union of both providers, so a control that exists only on GitLab passes for a GitHub target
and fails later, inside `control.Run`.

The user wants:

- one policy evaluation per analyzer;
- Rego as simple as possible, one file per control, split by provider;
- a global `plumber.rego` that runs the provider's controls;
- a typed schema per provider instead of a map of controls: `internal/schema`, which the user
  created, replaces `internal/control`.

## Goals

Each analyzer:

1. gets the workflows (GitHub) or `.gitlab-ci.yml` (GitLab) and parses them;
2. validates the requested controls: each one exists in the provider's schema;
3. builds the provider's schema: `Default()` without `--controls`, otherwise a new schema that
   holds only the requested controls, with their defaults;
4. runs the controls in one policy call.

## Non-goals

- The bundle and the OPA SDK: later, in their own change.
- Reading `.plumber.yaml`: the schema keeps its defaults until the config step.
- New controls.

## Anti-goals

- Report changes. Findings keep `"control": "containerImageMustNotUseForbiddenTags"` and their
  order. `make test-integration` and the e2e goldens don't move. The unknown-control error keeps
  its text: `unknown control names: <names> (valid: <names>)`, now with the provider's names only.
- Policies that have to know about selection: a control file reads `input` and `input.config`, as
  today.

## Approaches

- **Bundle loaded by the OPA SDK or the `rego` package:** dropped for now by the user.
- **Sources compiled at startup behind one `plumber.rego` (picked):** the engine compiles the
  embedded sources once, as today, and runs one query.
- **Selection by an `Enabled` flag on each control, or by running everything and filtering
  findings in Go:** rejected. The user wants a new schema that holds only the requested controls.

## Design

### The schema (`internal/schema`)

Later change: the table of controls below was dropped. The schema is the only list of controls, `internal/provider/control` selects them from its JSON, and a control is named by its path (`container.image_must_not_use_forbidden_tags`) everywhere, the CLI and the reports included.

Second later change (`2026-12-08-engine-controls-list-design.md`): the schema is no longer the policy input. Each provider maps it to a `[]policy.Control` (path and config), `policy.Select` picks the `--controls` ones, and `internal/provider/control` is gone.

The user's layout stays: `schema.Plumber{Github *github.Github; Gitlab *gitlab.Gitlab}`. Each
provider groups its controls by topic (`Container`), with one struct per control and a
`Default()`.

Changes to the user's files:

- **Control fields become pointers with `omitempty` (our call).** A control left out of the
  schema is then absent from the policy input:
  `ImageMustNotUseForbiddenTags *ImageMustNotUseForbiddenTags \`json:"image_must_not_use_forbidden_tags,omitempty"\``.
- **The JSON keys become the Rego package path, so they must match exactly.** The control key is
  `image_must_not_use_forbidden_tags` on both providers (today `image_must_not_use_for_tags` and
  `image_must_not_use_for_any_tags`). The field is `must_be_pinned_by_digest` (today
  `must_pinned_by_digest`).
- **Doc comments and gofmt, for lint.**

Each provider package (`internal/provider/<provider>/controls.go`) gets the table of its controls and its selection. The user moved them there from `internal/schema`, which holds only structs and constructors:

```go
// control is one control of the schema: its name on the CLI and in reports,
// its path in the schema (the Rego package under the provider), and how to
// copy it from one schema to another.
type control struct {
	name string // containerImageMustNotUseForbiddenTags
	path string // container.image_must_not_use_forbidden_tags
	copy func(dst, src *schemagithub.Github)
}

// selectControls returns Default() when names is empty, otherwise a new Github with
// only the named controls, at their defaults. An unknown name is an error
// that lists the valid ones.
func selectControls(names []string) (*schemagithub.Github, error)

// controlName returns the CLI name of the control at path, for the findings.
func controlName(path string) string
```

### Rego

```
internal/policy/policies/
  plumber/plumber.rego                                   package plumber
  github/container/image_must_not_use_forbidden_tags/    package github.container.image_must_not_use_forbidden_tags
  gitlab/container/image_must_not_use_forbidden_tags/    package gitlab.container.image_must_not_use_forbidden_tags
  lib/images/  schemas/  .regal/                         as today
```

```rego
package plumber

deny contains object.union(d, {"control": concat(".", [group, name])}) if {
	some provider in {"github", "gitlab"}
	some group, controls in input[provider]
	some name, config in controls
	some d in data[provider][group][name].deny with input.config as config
}
```

- The input is the parsed document (`workflows`, or the GitLab CI config), with the
  `schema.Plumber` keys next to it: `{"github": {...}, "workflows": [...]}`.
- `lib/images` and the policy schemas (`schemas/github.json`, `gitlab.json`) read the new config
  keys (`must_be_pinned_by_digest`).
- Regal's `with-outside-test-context` fires on the `with`. Its `# regal ignore:` says why: this
  is the one place that sets `input.config`.

### The engine (`internal/policy`)

`internal/control` goes away. The engine moves to `internal/policy` (our call: the schema holds
no OPA code):

```go
// Eval runs data.plumber.deny once on input and returns its findings, with
// control set to the schema path of the control that raised each one.
func Eval(ctx context.Context, input any) ([]finding.Finding, error)
```

It keeps today's `compile`, `policyInput` and `findings`, with the policies embedded and compiled
once.

### The analyzers

```go
func (a *Analyzer) Run(ctx context.Context) ([]finding.Finding, error) {
	s, err := selectControls(a.controls) // steps 2 and 3
	tok, err := token()
	r, err := a.fetch(...)              // step 1
	in, err := Load(r)
	// warnings as today
	found, err := policy.Eval(ctx, input{in, schema.Plumber{Github: s}}) // step 4
	// each f.Control = controlName(f.Control); finding.Sort(found)
}
```

Validation still runs before the token check and the fetch.

### Tests

- Rego: `plumber_test.rego` covers these cases:
  - one control with its config;
  - a provider with no controls, which gives no findings;
  - GitLab;
  - a GitHub document with a GitLab schema, which gives no findings;
  - the `control` path on each finding.

  The moved policies keep their tests, at 100% coverage.
- Go:
  - `schema/github` and `schema/gitlab` test `Default`. Each provider's `controls_test.go` tests
    `controlName`, `selectControls` and `controlPaths`. The `selectControls` rows are: empty, one,
    duplicates, unknown, and unknown with a duplicate. `controlPaths` is checked against the JSON
    keys of `Default()` and against a `policy.rego` at each path.
  - `policy` tests `Eval` and the compile.
  - The provider analyzer tests keep their rows.
- `make test-integration` and the e2e goldens don't change.

### Docs

- `docs/project-structure.md` ("Policies"): drop "so there is none" about a `plumber/` directory,
  and describe the new paths and the schema.
- `docs/analyze-flow.md` and `docs/new-features.md`.
- The AGENTS.md layout: `internal/schema` and `internal/policy` replace `internal/control`.
