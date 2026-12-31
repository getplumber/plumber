# Add a check

This guide adds a complete check, from its setting to its golden file. The example is `github.workflow.jobs.timeouts`: each job
must set `timeout-minutes`, and not above a maximum. Plumber doesn't have this check, so you can follow the guide on a
branch of your own. All the code below compiles and passes every test.

A check has two sides. Go says what the check reads and shapes the data. A policy in Rego reads that data and the
settings, and decides every finding ([ADR 0021](decisions/0021-checks-declare-their-needs-and-build-their-input.md)).

Run the commands of this page from `v1/`, so without the `-C v1` of the other pages. Set up your tools first
([CONTRIBUTING.md](../CONTRIBUTING.md#set-up)).

## 1. Choose its place

A check is at `<block>.<group>.<control>.<check>` in `.plumber.yaml`. mise has no group. Look for a control about the same
topic: ours goes in `github.workflow.jobs`. A control has the same path everywhere:

| What | Where |
|---|---|
| Its settings and defaults | `internal/config/github/workflow/jobs.go` |
| Its issue codes and texts | `internal/catalog/github/workflow/jobs.go` |
| Its Go side | `internal/analyzer/github/workflow/jobs/timeouts.go` |
| Its policy | `internal/policy/policies/github/workflow/jobs/timeouts/policy.rego` |

When GitHub and GitLab both have the check, each has its own policy. Settings types they share go in
`internal/config/setting/`, texts in `internal/catalog/`, data work in `internal/analyzer/shared/`, and decisions in
`internal/policy/policies/lib/`.

## 2. Add its settings

In `internal/config/github/workflow/jobs.go`:

```go
type Jobs struct {
	setting.Toggle

	WeakenedSecurityJobs WeakenedSecurityJobs `json:"weakened_security_jobs"`
	Timeouts             Timeouts             `json:"timeouts"`
}

type Timeouts struct {
	setting.Toggle

	MaxMinutes int `json:"max_minutes"`
}
```

`setting.Toggle` is the `enabled` key. Set the defaults in `defaultJobs()`. A check that not every team wants is off, so
this one doesn't set `Enabled: true`:

```go
Timeouts: Timeouts{MaxMinutes: 60},
```

Add a section for the check to `docs/config-reference.md`, in the form of its neighbours, and change the description of the
control there if needed. Add the name of the check, `timeouts`, to `TestJobs` in `jobs_test.go`. A check that is off by default
also goes in the list of `TestDefault`, in `internal/config/github/github_test.go`.

## 3. Add its issue code

In `internal/catalog/github/workflow/jobs.go`, add an issue to the control, and change its `Description`
so that it covers the new check:

```go
Issues: append(catalog.WeakenedSecurityJobsIssues("GH-WORKFLOW-JOBS-1"), catalog.Issue{
	Code:        "GH-WORKFLOW-JOBS-2",
	Setting:     "timeouts",
	Severity:    catalog.SeverityLow,
	Convention:  true,
	Title:       "Job with no short timeout",
	Fix:         "set timeout-minutes on the job",
	Description: "The job has no timeout-minutes, or a longer one than the configuration allows. GitHub stops a job after 6 hours by default.",
	Remediation: "Set timeout-minutes on the job, at or below max_minutes.",
}),
```

- `Code` takes the next number of its control. A code never changes once it is released, so it also goes in the frozen
  list of `internal/catalog/builtin/builtin_test.go`. A new code has no `OldCode`.
- `Setting` is the name of the check in `.plumber.yaml`.
- `Severity` is a fixed value that only Plumber's platform reads. The report computes its own from the attack paths, so a
  convention on no path is `info` in the golden file of step 7.
- `Fix` is one short line that says what to change, at most 90 characters, with no final period. The report prints it
  under the finding.
- `Convention: true` marks a rule that a team chooses and that gives an attacker nothing. It never changes the grade
  ([ADR 0024](decisions/0024-the-score-comes-from-the-attack-paths.md)). Its code goes in the list of `TestConventions` and in
  the
  [team rules](understand-the-score.md#team-rules) of the user page, in a new row if none fits.
- Any other code has an `OWASP` label, and a `CWE` one when it fits. A new label gets its official name in
  `internal/catalog/label.go` ([ADR 0025](decisions/0025-labels-name-a-problem-they-dont-rank-it.md)).

## 4. Read the data

A check names its needs: the data the analyzer must read for it. They are in the `need` package of the analyzer, and ours
is `need.Workflows`, the parsed workflow files. Mark a need `check.Optional` when the check works without it. A new need
of the GitHub or GitLab analyzer names the right its read needs from the token, which `plumber explain` prints. Check
the right in the provider's documentation, or in its source when the documentation doesn't say.

The model holds only what the checks read, so it may not have your key yet. `timeout-minutes` isn't there. In
`internal/analyzer/github/model/model.go`, add the field to `Job`, under GitHub's own name:

```go
TimeoutMinutes  Scalar            `json:"timeout-minutes,omitzero"`
```

The model is filled by hand to keep the line of each value. In the function that reads a job, next to `continue-on-error`:

```go
if v := yamldoc.Value(node, "timeout-minutes"); v != nil {
	j.TimeoutMinutes = located(v)
}
```

Then add a row to `TestParse` in `model_test.go`. If you forget to fill the field, the check sees no timeout anywhere.

On GitLab, this takes more:

- A job has no single node: a key can come from the job, from a job it `extends`, or from `default:`. Read it as `tags` does
  in `internal/analyzer/gitlab/model/runner.go`, and test it in the `_test.go` of the file you change.
- A remote run takes the values from the pipeline that GitLab merged, which has no lines, and the lines from the files. So
  also add the field to `model/resolve.go`, as in `locateKeyword(j.Tags, l.Tags, j)`, with a row in `TestResolve`. No other
  test fails when you forget it, and the findings of a remote run get a wrong line
  ([ADR 0019](decisions/0019-gitlab-reads-the-resolved-pipeline.md)).

For data that no need gives, declare a new one in `need`, add its field to `document.Document`, and register its read in
the analyzer's `needs.go`. The read itself goes in a file of its own, such as `gitlab/variables.go`.

## 5. Write the Go side

`internal/analyzer/github/workflow/jobs/timeouts.go` builds what the policy reads:

```go
package jobs

import (
	"cmp"
	"strconv"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type timeoutsInput struct {
	Jobs   []timedJob              `json:"jobs"`
	Config configworkflow.Timeouts `json:"config"`
}

type timedJob struct {
	Name     string `json:"name"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Written  string `json:"written"`
	Minutes  int    `json:"minutes"`
	Resolved bool   `json:"resolved"`
}

func Timeouts(cfg configworkflow.Timeouts) check.Check {
	return check.New("timeouts", "github.workflow.jobs.timeouts", cfg, func(doc *document.Document) (any, error) {
		in := timeoutsInput{Jobs: []timedJob{}, Config: cfg}
		for _, w := range doc.Workflows {
			for _, job := range w.Jobs {
				if job.Uses != "" {
					continue
				}
				written := job.TimeoutMinutes
				minutes, err := strconv.Atoi(written.Value)
				in.Jobs = append(in.Jobs, timedJob{
					Name: job.ID, File: w.Plumber.Path, Line: cmp.Or(written.Line, job.Plumber.Line),
					Written: written.Value, Minutes: minutes, Resolved: err == nil,
				})
			}
		}
		return in, nil
	}).WithNeeds(need.Workflows)
}
```

- It decides nothing. It passes the settings under `config`, and doesn't compare the timeout with the maximum. When Go
  changes the form of a value, such as an image name, it changes the setting it is compared with in the same way, as for
  `exempt_images`.
- Data that can't be known stays in, with a mark. A timeout written `${{ inputs.minutes }}` has `Resolved: false`, and
  the policy says what to do with it.
- On GitLab, a missing key can be unknown too, because the job may extend one that the run can't read. Mark it apart from
  a key that is really absent, as `UnresolvedTags` does, or the policy reports a job that is fine.
- Each item has the file and line that a finding reports.
- Lists are never nil, so the policy always gets a list.

The same things on each provider:

| | GitHub | GitLab |
|---|---|---|
| The usual need | `need.Workflows` | `need.Pipeline` |
| The jobs | `doc.Workflows`, then `w.Jobs` | `doc.CI.Jobs` |
| A value with its line | `model.Scalar` | `*model.Keyword`, which also has its `File` |
| The file of a job | `w.Plumber.Path` | `cmp.Or(job.Plumber.File, doc.CI.Plumber.Path)` |
| A job that runs nothing itself | `job.Uses != ""` | `job.Plumber.Trigger` |

Code that only this check needs, such as a parser, goes in a file next to it.

Its test gives a document to the check and compares the input. This is the part of `timeouts_test.go` after the imports:

```go
func TestTimeouts(t *testing.T) {
	t.Parallel()
	cfg := configworkflow.Timeouts{MaxMinutes: 30}
	job := func(timeout model.Scalar) model.Job {
		return model.Job{ID: "build", TimeoutMinutes: timeout, Plumber: model.JobFacts{Line: 4}}
	}
	type want struct{ jobs []timedJob }
	tests := []struct {
		name string
		job  model.Job
		want want
	}{
		{name: "a number", job: job(model.Scalar{Value: "10", Line: 6}), want: want{jobs: []timedJob{{Name: "build", File: "ci.yml", Line: 6, Written: "10", Minutes: 10, Resolved: true}}}},
		{name: "none", job: job(model.Scalar{}), want: want{jobs: []timedJob{{Name: "build", File: "ci.yml", Line: 4}}}},
		{name: "an expression", job: job(model.Scalar{Value: "${{ inputs.t }}", Line: 6}), want: want{jobs: []timedJob{{Name: "build", File: "ci.yml", Line: 6, Written: "${{ inputs.t }}"}}}},
		{name: "a call to a reusable workflow has no timeout", job: model.Job{ID: "call", Uses: "./.github/workflows/w.yml"}, want: want{jobs: []timedJob{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{tt.job}}}}
			got, err := Timeouts(cfg).Input(doc)
			require.NoError(t, err)
			assert.Equal(t, timeoutsInput{Jobs: tt.want.jobs, Config: cfg}, got)
		})
	}
}
```

Then turn the check on in `internal/analyzer/github/controls.go`:

```go
check.NewControl("workflow.jobs", s.Jobs, jobs.WeakenedSecurityJobs(s.Jobs.WeakenedSecurityJobs), jobs.Timeouts(s.Jobs.Timeouts)),
```

A check that is on by default also goes in the list of `TestControls`, in `controls_test.go`, with its needs. A check
whose findings can start an attack path is also in the `Checks` of the analyzer's `attack` package, or in `PathChecks`
for mise. Such a check must be on by default.

## 6. Write the policy

`internal/policy/policies/github/workflow/jobs/timeouts/policy.rego`, in a package named after the path of the check:

```rego
# METADATA
# title: Timeouts
# description: |
#   Each job must set a timeout that is short enough. A timeout that comes
#   from an expression isn't known, so it isn't a finding.
package github.workflow.jobs.timeouts

# METADATA
# title: No short timeout
# entrypoint: true
# description: A job sets no timeout, or a longer one than max_minutes (GH-WORKFLOW-JOBS-2).
deny contains {
	"code": "GH-WORKFLOW-JOBS-2",
	"file": job.file,
	"line": job.line,
	"job": job.name,
	"message": $"Job `{job.name}` {problem}.",
} if {
	some job in input.jobs
	problem := _problem(job)
}

_problem(job) := "has no `timeout-minutes`" if job.written == ""

_problem(job) := $"can run for {job.minutes} minutes, and the maximum is {input.config.max_minutes}" if {
	job.resolved
	job.minutes > input.config.max_minutes
}
```

- Each `deny` rule has a title, a description and `entrypoint: true`, and gives the code, file, line and message. A finding
  about a job also has `job`.
- When you find yourself parsing text in a policy, do it in Go instead.

Its test, `policy_test.rego`, is a table: one case for each way to raise a code, and cases that raise nothing. Together
they must cover every line.

```rego
package github.workflow.jobs.timeouts_test

import data.github.workflow.jobs.timeouts as policy

cases := {
	"none": {
		"job": {"written": "", "minutes": 0, "resolved": false},
		"want": {"Job `build` has no `timeout-minutes`."},
	},
	"too long": {
		"job": {"written": "90", "minutes": 90, "resolved": true},
		"want": {"Job `build` can run for 90 minutes, and the maximum is 60."},
	},
	"the maximum": {"job": {"written": "60", "minutes": 60, "resolved": true}, "want": set()},
	"an expression": {"job": {"written": "${{ inputs.t }}", "minutes": 0, "resolved": false}, "want": set()},
}

test_deny[name] if {
	some name, tc in cases
	job := object.union({"name": "build", "file": "ci.yml", "line": 4}, tc.job)
	found := policy.deny with input as {"jobs": [job], "config": {"max_minutes": 60}}
	{f.message | some f in found} == tc.want
}

test_finding if {
	job := {"name": "build", "file": "ci.yml", "line": 4, "written": "", "minutes": 0, "resolved": false}
	found := policy.deny with input as {"jobs": [job], "config": {"max_minutes": 60}}
	{[f.code, f.file, f.line, f.job] | some f in found} == {["GH-WORKFLOW-JOBS-2", "ci.yml", 4, "build"]}
}
```

## 7. Run it from the outside

The local suite runs the real binary. Create a small repository in `test/v1/local/testdata/inputs/timeouts/`, with a
`.plumber.yaml`:

```yaml
version: "3.0"
github:
  workflow:
    jobs:
      timeouts:
        enabled: true
        max_minutes: 30
```

and `.github/workflows/ci.yml`:

```yaml
on: push
permissions: {}
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 90
    steps:
      - run: make build
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - run: make test
```

Add a row to `test/v1/local/analyze_test.go`:

```go
{name: "analyze-offline-timeouts", args: []string{"analyze", "--offline", "--controls", "github.workflow.jobs", "-o", "-"}, dir: "timeouts"},
```

Let the test write the golden files:

```sh
go test -tags cli ./test/v1/local -update
```

`-update` accepts whatever Plumber printed, so read `git diff` and the new file. The new golden must have one finding, on line 6:

```json
{
  "code": "GH-WORKFLOW-JOBS-2",
  "analyzer": "github",
  "control": "workflow.jobs",
  "severity": "info",
  "file": ".github/workflows/ci.yml",
  "line": 6,
  "job": "build",
  "message": "Job `build` can run for 90 minutes, and the maximum is 30."
}
```

Two other goldens change: `config-generate`, which prints the settings of the new check, and `explain-list`, which prints the
description of the control.

## 8. Check everything

```sh
make test
make test-integration-v1
make test-rego
make lint
```

If a step is missing, a test says so:

| Forgotten | What fails |
|---|---|
| The check in `controls.go`, or its policy | `TestBuildMatchesPolicies` |
| Its issue code, or its `Setting` | `TestIssuesMatchSettings` |
| A code that only the policy or only the catalog has | `TestPolicyCodesMatchCatalog` |
| A field name that differs between Go and the policy | `TestPoliciesReadInputFields` |
| The code in the frozen list, or in the team rules | the tests of `internal/catalog/builtin` |
| Its section in `docs/config-reference.md` | `TestChecksAreDocumented` |
| A case of the policy | `make test-rego`, below 100% |

Then [open the pull request](../CONTRIBUTING.md#open-the-pull-request), with the example of a CI file that
[Test it](../CONTRIBUTING.md#test-it) asks for.
