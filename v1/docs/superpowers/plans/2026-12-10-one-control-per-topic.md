# One control per topic: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `--controls`, the report and the docs name a topic (`container`), and a topic holds named checks that turn on and off one by one.

**Architecture:** The engine goes first and keeps the current check names: a `policy.Control` gets a list of checks, and `plumber.rego` walks it. Each provider's config and policies then take the new names, one provider per task. Every task leaves the build and the suites green.

**Tech stack:** Go (version in `go.mod`), OPA and Rego, Regal, testify.

**Spec:** `v1/docs/superpowers/specs/2026-12-10-one-control-per-topic-design.md`. Its "Names" table has every check name.

**Issue:** getplumber/monorepo#935

## Before Task 1

- The sync from `main` (rule 4 of `v1/AGENTS.md`) has merged into `release/v1`, in its own PR. It brings `jobsMustRunOnAuthorizedRunners`. If `pkg/config` doesn't have that control after the sync, stop and ask.
- Create the branch linked to the issue. The uncommitted spec and plan come along with the switch:
  `gh issue develop 935 --repo getplumber/monorepo --branch-repo getplumber/plumber --base release/v1 --name feature/935-one-control-per-topic --checkout`

## Global constraints

- Work only under `v1/`. No new dependency.
- No comments in Go or Rego, except `# METADATA` and directives. The comments already in `_test.rego` files and in `testdata/inputs.yaml` stay.
- Before writing Go, run `sh .agents/skills/use-modern-go/scripts/run-tool.sh list --file-path <file.go>` from the repository root and follow it.
- Each Go file has its `_test.go`, table-driven with testify. Each package keeps at least 80% coverage, and Rego 100%.
- Findings keep their code, severity, message and position. Only `control` changes.
- Settings inside a check keep their keys and default values. `mise` doesn't change.
- Don't edit `test/v0`, `docs/golden-*-diff.md` or `docs/default-config-diff.md`.
- Leave everything uncommitted: the maintainer reviews the diff before any commit. Where the workflow says to commit, run the task's checks instead.

## Review focus

1. A name with its check, `container.forbidden_tags` or the old `container.image_must_not_use_forbidden_tags`, is an unknown control and the error lists the valid topics (Task 1).
2. A control that is off runs none of its checks, even the ones that are on (Task 1).
3. Turning off one check in the file leaves the topic's other checks and settings at their defaults (Task 2).
4. Turning on one GitLab `merge_request` check in the file is enough for it to run, because the topic is on by default (Task 3).
5. A policy whose check is off by default and that `controls.go` forgets still fails the mapping test (Task 1).

---

### Task 1: The engine runs a control's checks

**Files:**
- Modify: `v1/internal/policy/control.go`, `control_test.go`, `policy_test.go`
- Modify: `v1/internal/policy/policies/plumber/plumber.rego`, `plumber_test.rego`, `testdata/inputs.yaml`
- Modify: `v1/internal/provider/{github,gitlab}/controls.go`, `controls_test.go`, `analyzer_test.go`
- Modify: `v1/internal/cli/analyze/analyze_test.go:184`
- Modify: `v1/test/v1/e2e/{github,gitlab}_test.go`, the four goldens in `v1/test/v1/e2e/testdata/*/golden/`, and `v1/test/v1/local/testdata/golden/TestAnalyze/analyze-unknown-control.yaml`

**Interfaces, used by Tasks 2 and 3:**

```go
type Check struct {
	Name    string `json:"name"`
	Enabled bool   `json:"-"`
	Config  any    `json:"config"`
}

type Control struct {
	Name   string  `json:"name"`
	Checks []Check `json:"checks"`
}

func NewControl(name string, enabled bool, checks ...Check) Control
func Select(all []Control, names []string) ([]Control, error)
```

`Add` is deleted. A control with no check is off.

- [ ] **Step 1: Write the Go engine tests.** Replace `TestAdd` with `TestNewControl`, with `x` and `y` two checks that are on and `off` one that isn't:

| Row | Call | Want |
|---|---|---|
| `checks on` | `NewControl("a", true, x, y)` | `Control{Name: "a", Checks: []Check{x, y}}` |
| `one check off` | `NewControl("a", true, x, off)` | `Control{Name: "a", Checks: []Check{x}}` |
| `control off` | `NewControl("a", false, x, y)` | `Control{Name: "a"}` |
| `every check off` | `NewControl("a", true, off)` | `Control{Name: "a"}` |

In `TestSelect`, the controls become `a`, `b` and `c` (one check each) and `off` (none). Keep the rows and add one:

| Row | Names | Want |
|---|---|---|
| `no name, every control turned on` | none | `a, b, c` |
| `order of all kept` | `c, a` | `a, c` |
| `unknown and duplicate` | `nope, a, nope` | `unknown control names: nope (valid: a, b, c, off)` |
| `a check is not a control` | `a.x` | `unknown control names: a.x (valid: a, b, c, off)` |
| `turned off` | `a, off` | `controls turned off in the configuration: off` |

- [ ] **Step 2: Run them.** `cd v1 && go test ./internal/policy/ -run 'TestNewControl|TestSelect'`. Expected: the build fails on `NewControl`.

- [ ] **Step 3: Implement `Check`, `Control`, `NewControl` and `Select`** in `control.go`. `NewControl` must return nil `Checks`, not an empty slice, for a control that is off. Keep both error texts as they are.

- [ ] **Step 4: Write the Rego tests.** Every control in `plumber/testdata/inputs.yaml` takes this shape:

```yaml
controls:
  - name: container
    checks:
      - name: image_must_not_use_forbidden_tags
        config: {tags: [latest], must_be_pinned_by_digest: false}
```

The expected `control` in `plumber_test.rego` becomes `"container"`. Add an input `two_checks`: the same check listed twice, once with `{tags: [latest], must_be_pinned_by_digest: false}` and once with `{tags: [], must_be_pinned_by_digest: true}`. Its test expects:

```rego
summary(deny) == {["ISSUE-102", "container", 9], ["ISSUE-103", "container", 9]}
```

- [ ] **Step 5: Run them.** `make -C v1 test-rego`. Expected: the `plumber_test` cases fail.

- [ ] **Step 6: Change both rules of `plumber.rego`.** The body of the GitHub one, and the same for GitLab with `data.gitlab`:

```rego
deny contains object.union(finding, {"control": control.name}) if {
	input.provider == "github"
	some control in input.controls
	some check in control.checks

	# regal ignore:with-outside-test-context
	some finding in data.github[control.name][check.name].deny with input as _policy_input(check.config)
}
```

Keep the existing explanations around the directive, and update the metadata descriptions: a control has a name and checks, and a check has a name and a config.

- [ ] **Step 7: Write the mapping tests** in both `controls_test.go`. `TestControls` has three rows:

| Row | Section | Want |
|---|---|---|
| `default` | `Default()` | `container` with the check `image_must_not_use_forbidden_tags`, on, with its default config |
| `check off` | `Default()` with that check's `Enabled` set to false | `Control{Name: "container"}` |
| `every control left out` | the zero section | `Control{Name: "container"}` |

`TestControlsMatchPolicies` compares `<control>.<check>` with the `policy.rego` directories. It runs on a section where every check is on, so a check that is off by default is compared too. Build that section with a helper in each test file:

```go
func everyCheckOn(t *testing.T) *configgithub.Github
```

It marshals `Default()` to a `map[string]any`, sets every `enabled` key to true at any depth, and unmarshals the result into a new section.

- [ ] **Step 8: Change both `controls.go`.** The check is still a pointer here, so it guards against nil; Tasks 2 and 3 remove the guard:

```go
func controls(s *configgithub.Github) []policy.Control {
	tags := s.Container.ImageMustNotUseForbiddenTags
	return []policy.Control{
		policy.NewControl("container", true,
			policy.Check{Name: "image_must_not_use_forbidden_tags", Enabled: tags != nil && tags.Enabled, Config: tags},
		),
	}
}
```

- [ ] **Step 9: Update the callers' tests.** `policy_test.go`, both `analyzer_test.go` and `analyze_test.go` use the new shape, the name `container` and the finding control `container`.

- [ ] **Step 10: Update the black-box suites.** The four e2e rows pass `--controls container`. In their goldens, change `command` and each `control`, and nothing else. In `analyze-unknown-control.yaml`, the list becomes `(valid: container)`.

- [ ] **Step 11: Run everything.** Expected: all pass, `0 issues.` from lint.

```sh
cd v1 && go test -cover ./... && cd ..
make -C v1 test-rego test-integration lint
make -C v1 test-e2e-v1-github test-e2e-v1-gitlab
```

The e2e targets need `GITHUB_TOKEN` and `GITLAB_TOKEN`. If a token is missing, say the e2e suites weren't run.

---

### Task 2: GitHub's topics and check names

**Files:**
- Modify: `v1/pkg/config/github/*.go` and their tests
- Modify: `v1/pkg/config/decode_test.go`, `default_test.go`
- Rename: `v1/internal/policy/policies/github/container/image_must_not_use_forbidden_tags/` to `forbidden_tags/`
- Modify: `v1/internal/provider/github/controls.go`, `controls_test.go`
- Modify: the `github` inputs of `plumber/testdata/inputs.yaml` and `policy_test.go`

**Interfaces:**
- Consumes: `policy.NewControl`, `policy.Check`.
- Produces: `Github`'s topic structs, each `control.Toggle` plus one value field per check. Task 3 follows the same shape.

```go
type Container struct {
	control.Toggle

	ForbiddenTags ForbiddenTags `json:"forbidden_tags"`
}
```

Naming rules, for both providers:
- The JSON key is the spec's check name, and the field is that name in Go case (`PinnedBySHA`, `KnownCVEs`).
- The type has the field's name, except `Protection`'s `ProtectedBranches` and `ProtectedTags`.
- Topics and checks have no `omitzero`, so the JSON lists every check, off ones included. Settings inside a check keep their tags.

- [ ] **Step 1: Write the config tests.**
  - Each topic's test asserts the exact key set of the zero struct: `enabled` and the spec's check names. For example, `jsonKeys(t, Container{})` is `enabled, forbidden_tags`.
  - `TestGithub` has one row: the zero section lists the six topics, each with `enabled` false.
  - `TestDefault` asserts by reflection that every topic is on, and that every check is on except `workflow.required_actions`. It keeps the assertion that a caller's change to `Tags` doesn't reach the next `Default()`.
  - In `decode_test.go`, use the new path in the GitHub rows, and add a row `one check off`: decoding `github: {pipeline: {docker_in_docker: {enabled: false}}}` over `Default()` gives `Default()` with only `Pipeline.DockerInDocker.Enabled` false.

- [ ] **Step 2: Run them.** `cd v1 && go test ./pkg/config/...`. Expected: the build fails on the new names.

- [ ] **Step 3: Rename and reshape the GitHub config.** Every `default<Topic>()` sets `Toggle: control.Toggle{Enabled: true}` on the topic. Check defaults keep their values.

- [ ] **Step 4: Rename the policy.** Use `git mv`. The packages become `github.container.forbidden_tags` and `github.container.forbidden_tags_test`. In the metadata, `custom.control` becomes `container`, with `check: forbidden_tags` next to it. The `issues` list stays until #796.

- [ ] **Step 5: Map the new names.** `controls.go` has no nil guard left:

```go
func controls(s *configgithub.Github) []policy.Control {
	c := s.Container
	return []policy.Control{
		policy.NewControl("container", c.Enabled,
			policy.Check{Name: "forbidden_tags", Enabled: c.ForbiddenTags.Enabled, Config: c.ForbiddenTags},
		),
	}
}
```

`TestControls` gets a row `control off`: `Default()` with `Container.Enabled` false gives `Control{Name: "container"}`.

- [ ] **Step 6: Run everything.** The commands of Task 1, Step 11, without the GitLab e2e target. Expected: all pass, and no golden changes.

---

### Task 3: GitLab's topics and check names

**Files:**
- Modify: `v1/pkg/config/gitlab/*.go` and their tests
- Modify: `v1/pkg/config/decode_test.go`
- Rename: `v1/internal/policy/policies/gitlab/container/image_must_not_use_forbidden_tags/` to `forbidden_tags/`
- Modify: `v1/internal/provider/gitlab/controls.go`, `controls_test.go`
- Modify: the `gitlab` inputs of `plumber/testdata/inputs.yaml` and `policy_test.go`, and the metadata of `policies/lib/images/images.rego` and `plumber.rego`, which name the old control

**Interfaces:**
- Consumes: the shape and naming rules of Task 2.
- More type names, because a package can't declare one twice or they would read badly: `ContainerAuthorizedSources`, `ComponentAuthorizedSources`, `FunctionAuthorizedSources`, `ProtectedVariables`, `MaskedVariables`, `OutdatedIncludes`.

- [ ] **Step 1: Write the config tests,** as in Task 2, for the nine topics.
  - In `TestDefault`, every topic is on. These checks are off: all of `merge_request`, `project` and `variables`, and `pipeline`'s `hardcoded_jobs`, `required_components` and `required_templates`. If the sync ships `authorized_runners` off, it joins the list here and in Task 2.
  - In `decode_test.go`, use the new path in the GitLab rows, and add a row `check off by default turned on`: decoding `gitlab: {merge_request: {approval_coverage: {enabled: true}}}` over `Default()` gives `MergeRequest.Enabled` and `MergeRequest.ApprovalCoverage.Enabled` both true, and the other three checks off.

- [ ] **Step 2: Run them.** `cd v1 && go test ./pkg/config/...`. Expected: the build fails on the new names.

- [ ] **Step 3: Rename and reshape the GitLab config,** with every topic on.

- [ ] **Step 4: Rename the policy and map it,** as in Task 2, Steps 4 and 5, with package `gitlab.container.forbidden_tags` and the same `control off` row.

- [ ] **Step 5: Check that no old name is left in the code.** Expected: no output.

```sh
grep -rnE 'image_must_not_use_forbidden_tags|ImageMustNotUseForbiddenTags|policy\.Add' v1/cmd v1/internal v1/pkg v1/test/v1
```

- [ ] **Step 6: Run everything.** The commands of Task 1, Step 11. Expected: all pass, and no golden changes.

---

### Task 4: Docs

**Files:**
- Create: `v1/docs/adr/0013-one-control-per-topic.md`, or the next free number
- Modify: `v1/docs/{config-reference,project-structure,feature-inventory,new-features,analyze-flow}.md`, `v1/docs/adr/0009-the-policy-engine-has-its-own-model.md`, `v1/docs/adr/0011-what-the-built-in-default-leaves-out.md`, `v1/AGENTS.md`

- [ ] **Step 1: `config-reference.md`.** One `###` section per control with its `enabled` key, and one `####` section per check, such as `github.container.forbidden_tags`. Each check keeps its description and settings table, and gains an `enabled` row.
- [ ] **Step 2: `feature-inventory.md`.** The v1 paths of the "Controls" table become the spec's names. The paragraph above it explains controls and checks. The 27 benched controls point to monorepo#934, and v1 ships without them.
- [ ] **Step 3: `project-structure.md`, `analyze-flow.md`, `new-features.md` and ADR 0009.** A control is a topic with checks, and each check has its own package. `enabled: false` is already read by the engine, and only the file still waits for step 7.
- [ ] **Step 4: The new ADR.** Why a control is a topic, why each check has its own `enabled`, and why topics are on by default when their checks are off. Link it from ADR 0011.
- [ ] **Step 5: `AGENTS.md`.** The Layout lines on `pkg/config`, `internal/policy` and `controls.go`, and the e2e section: a row runs a whole control.
- [ ] **Step 6: Run the humanizer skill** on the Markdown that changed.
- [ ] **Step 7: Last checks.** The grep must print nothing except lines of the v0 to v1 history:

```sh
grep -rnE '(container|protection|pipeline|merge_request|project|variables|includes|components|functions|actions|secrets|workflow)\.[a-z_]*must_' v1/docs v1/AGENTS.md --exclude-dir=superpowers --exclude-dir=dist --exclude='*-diff.md'
make -C v1 docs test-rego test-integration lint
```

- [ ] **Step 8: Report.** Say that everything is uncommitted and ready for review, and that the maintainer still has to regenerate the three comparison documents. The PR body must explain the five golden changes of Task 1.
