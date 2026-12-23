package policies_test

import (
	"context"
	"strings"
	"testing"

	"github.com/getplumber/plumber/internal/ir"
)

// TestIssue701_WorkflowLockfile pins #542 and #658: a step the collector
// marked lockedByLockfile (its workflow onboarded, its reference locked)
// runs at the locked commit and no longer fires. A step of a workflow the
// lockfile does not list fires, saying so; a lockfile Plumber could not
// read locks nothing and names no gap. Reusable workflows are not in the
// lockfile schema: a reusable-workflow call fires whatever the lockfile,
// and so do the steps of a job appended from another repository's reusable
// workflow (its own lockfile is not read yet).
func TestIssue701_WorkflowLockfile(t *testing.T) {
	engine := newEngine(t)
	cfg := map[string]any{"actionsMustBePinnedByCommitSha": true}
	const (
		qemu    = "docker/setup-qemu-action@v3.6.0"
		codecov = "codecov/codecov-action@v5"
		call    = "octo/shared/.github/workflows/ci.yml@v1.2.0"
		buildx  = "docker/setup-buildx-action@v3.11.1"
	)
	read := &ir.WorkflowLockfile{Version: "v0.0.3", Workflows: map[string][]string{}}

	cases := []struct {
		name       string
		path       string
		lockfile   *ir.WorkflowLockfile
		locked     bool
		want       []string
		stepSuffix bool
	}{
		{name: "no lockfile", want: []string{qemu, codecov, call, buildx}},
		{name: "workflow listed", path: ".github/workflows/actions.lock", lockfile: read, locked: true, want: []string{call, buildx}},
		{name: "workflow not listed", path: ".github/workflows/actions.lock", lockfile: read, want: []string{qemu, codecov, call, buildx}, stepSuffix: true},
		{name: "lockfile unreadable", path: ".github/workflows/actions.lock", want: []string{qemu, codecov, call, buildx}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			via := []string{call}
			jobs := []ir.Job{
				{Name: "ci/build", Uses: []ir.Action{{Uses: qemu, LockedByLockfile: tc.locked}, {Uses: codecov, LockedByLockfile: tc.locked}}},
				{Name: "ci/shared", ReusableWorkflowUses: call},
				{Name: "ci/shared/test", Nested: true, Via: via, Uses: []ir.Action{{Uses: buildx, Nested: true, Via: via}}},
			}
			pipeline := &ir.NormalizedPipeline{ProjectPath: "me/repo", Jobs: jobs, WorkflowLockfilePath: tc.path, WorkflowLockfile: tc.lockfile}
			findings, err := evaluateStrict(engine, context.Background(), pipeline, cfg)
			if err != nil {
				t.Fatalf("evaluate: %v", err)
			}
			got := map[string]string{}
			for _, f := range findings {
				if f.Code == "ISSUE-701" {
					uses, _ := f.Data["uses"].(string)
					got[uses] = f.Message
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ISSUE-701 on %v, want exactly %v", got, tc.want)
			}
			for _, u := range tc.want {
				if _, ok := got[u]; !ok {
					t.Errorf("missing ISSUE-701 on %q (got %v)", u, got)
				}
			}
			if names := strings.Contains(got[call], "workflow lockfiles do not cover"); names != (tc.path != "") {
				t.Errorf("reusable-call message names the lockfile gap = %v, want %v: %q", names, tc.path != "", got[call])
			}
			for _, u := range []string{qemu, codecov} {
				if msg, ok := got[u]; ok && strings.Contains(msg, "which the workflow lockfile does not list") != tc.stepSuffix {
					t.Errorf("step %q names the unlisted workflow = %v, want %v: %q", u, !tc.stepSuffix, tc.stepSuffix, msg)
				}
			}
			if strings.Contains(got[buildx], "does not list") {
				t.Errorf("nested step names the scanned lockfile: %q", got[buildx])
			}
		})
	}
}
