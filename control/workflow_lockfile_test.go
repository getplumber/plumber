package control

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/getplumber/plumber/configuration"
	githubpkg "github.com/getplumber/plumber/github"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/policies"
)

const lockfileTaskWorkflow = `name: CI
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: codecov/codecov-action@v5
  shared:
    uses: octo/shared/.github/workflows/ci.yml@v1.2.0
`

const lockfilePath = ".github/workflows/actions.lock"

func pinnedShaConfig() *configuration.PlumberConfig {
	return &configuration.PlumberConfig{GitHub: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
		ActionsMustBePinnedByCommitSha: &configuration.ActionsPinnedByShaControlConfig{Enabled: boolPtr(true)},
	}}}
}

// lockfilePipeline mixes the shapes #542 separates: the repository's own
// steps (locked when the collector marked them, #658), a reusable-workflow
// call (never locked) and a job appended from another repository's
// reusable workflow (its steps are governed by that repository's lockfile,
// not read yet).
func lockfilePipeline(lockfile string, locked bool) *ir.NormalizedPipeline {
	via := []string{"octo/shared/.github/workflows/ci.yml@v1.2.0"}
	p := &ir.NormalizedPipeline{
		ProjectPath:          "me/repo",
		WorkflowLockfilePath: lockfile,
		Jobs: []ir.Job{
			{Name: "ci/build", Uses: []ir.Action{
				{Uses: "docker/setup-qemu-action@v3.6.0", Line: 11, LockedByLockfile: locked},
				{Uses: "codecov/codecov-action@v5", Line: 12, LockedByLockfile: locked},
				{Uses: "docker/build-push-action@0123456789abcdef0123456789abcdef01234567", Line: 13},
			}},
			{Name: "ci/shared", ReusableWorkflowUses: "octo/shared/.github/workflows/ci.yml@v1.2.0"},
			{Name: "ci/shared/test", Nested: true, Via: via, Uses: []ir.Action{
				{Uses: "docker/setup-buildx-action@v3.11.1", Nested: true, Via: via},
			}},
		},
	}
	if lockfile != "" {
		p.WorkflowLockfile = &ir.WorkflowLockfile{Version: "v0.0.3", Workflows: map[string][]string{}}
	}
	return p
}

func TestAggregate_WorkflowLockfileCoversOwnStepsOnly(t *testing.T) {
	pc := &configuration.PlumberConfig{GitHub: &configuration.ProviderConfig{}}

	stats := AggregateGitHubStats(lockfilePipeline(lockfilePath, true), pc)
	if stats.WorkflowLockfilePath != lockfilePath {
		t.Errorf("WorkflowLockfilePath = %q", stats.WorkflowLockfilePath)
	}
	want := []PinnedRef{
		{Job: "ci/build", Uses: "docker/setup-qemu-action@v3.6.0", Line: 11, PinnedVia: PinnedViaWorkflowLockfile},
		{Job: "ci/build", Uses: "codecov/codecov-action@v5", Line: 12, PinnedVia: PinnedViaWorkflowLockfile},
	}
	if !slices.Equal(stats.ActionRefsWorkflowLockfile, want) {
		t.Errorf("ActionRefsWorkflowLockfile = %+v, want %+v", stats.ActionRefsWorkflowLockfile, want)
	}
	if stats.ActionRefsUnpinned != 2 {
		t.Errorf("ActionRefsUnpinned = %d, want 2 (the reusable call and the nested step)", stats.ActionRefsUnpinned)
	}

	for name, p := range map[string]*ir.NormalizedPipeline{
		"without a lockfile":        lockfilePipeline("", false),
		"with an unlisted workflow": lockfilePipeline(lockfilePath, false),
	} {
		got := AggregateGitHubStats(p, pc)
		if len(got.ActionRefsWorkflowLockfile) != 0 || got.ActionRefsUnpinned != 4 {
			t.Errorf("%s: locked %v, unpinned %d, want none and 4", name, got.ActionRefsWorkflowLockfile, got.ActionRefsUnpinned)
		}
	}
}

// TestWorkflowLockfileRegoAndGoAgree keeps the unpinned counter equal to
// the ISSUE-701 findings, with and without the lockfile, and with a
// lockfile that does not list the workflow.
func TestWorkflowLockfileRegoAndGoAgree(t *testing.T) {
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load policies: %v", err)
	}
	pc := pinnedShaConfig()
	for _, tc := range []struct {
		lockfile string
		locked   bool
	}{{"", false}, {lockfilePath, true}, {lockfilePath, false}} {
		lockfile, pipeline := tc.lockfile, lockfilePipeline(tc.lockfile, tc.locked)
		findings, err := evaluateStrict(engine, context.Background(), pipeline, buildEngineConfig(pc.ControlsFor("github"), ""))
		if err != nil {
			t.Fatalf("evaluate: %v", err)
		}
		flagged := 0
		for _, f := range findings {
			if f.Code == string(CodeActionUnpinned) {
				flagged++
			}
		}
		if got := AggregateGitHubStats(pipeline, pc).ActionRefsUnpinned; got != flagged {
			t.Fatalf("lockfile %q: ActionRefsUnpinned = %d, ISSUE-701 findings = %d: the Go mirror drifted from the rule", lockfile, got, flagged)
		}
	}
}

// lockfileListing is a lockfile that onboards workflow only, with the
// step of lockfileTaskWorkflow (#658).
func lockfileListing(workflow string) string {
	return `version: 'v0.0.3'
workflows:
    '.github/workflows/` + workflow + `':
        - 'codecov/codecov-action@v5'
dependencies:
    'codecov/codecov-action@v5':
        ref: 'v5'
        commit: 'sha1-0123456789abcdef0123456789abcdef01234567'
`
}

func writeLockfileTaskRepo(t *testing.T, lockfile string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ci.yml"), []byte(lockfileTaskWorkflow), 0o644); err != nil {
		t.Fatal(err)
	}
	if lockfile != "" {
		if err := os.WriteFile(filepath.Join(dir, "actions.lock"), []byte(lockfile), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func issue701Uses(result *AnalysisResult) []string {
	var out []string
	for _, f := range result.Findings {
		if f.Code == string(CodeActionUnpinned) {
			uses, _ := f.Data["uses"].(string)
			out = append(out, uses)
		}
	}
	slices.Sort(out)
	return out
}

// TestRunGitHubAnalysis_WorkflowLockfile runs the whole local path on a
// checkout: with a lockfile that lists the workflow only the reusable call
// keeps its ISSUE-701, the control stays evaluated (failed, never
// skipped), and the locked step is counted. A lockfile that onboards
// another workflow only locks nothing here (#658).
func TestRunGitHubAnalysis_WorkflowLockfile(t *testing.T) {
	cases := []struct {
		name     string
		lockfile string
		want     []string
		locked   int
	}{
		{"no lockfile", "", []string{"codecov/codecov-action@v5", "octo/shared/.github/workflows/ci.yml@v1.2.0"}, 0},
		{"workflow listed", lockfileListing("ci.yml"), []string{"octo/shared/.github/workflows/ci.yml@v1.2.0"}, 1},
		{"workflow not listed", lockfileListing("release.yml"), []string{"codecov/codecov-action@v5", "octo/shared/.github/workflows/ci.yml@v1.2.0"}, 0},
	}
	for _, tc := range cases {
		conf := &configuration.Configuration{ProjectPath: "owner/repo", GitRepoRoot: writeLockfileTaskRepo(t, tc.lockfile), PlumberConfig: pinnedShaConfig()}
		result, err := RunGitHubAnalysis(conf)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := issue701Uses(result); !slices.Equal(got, tc.want) {
			t.Errorf("%s: ISSUE-701 on %v, want %v", tc.name, got, tc.want)
		}
		if n := len(result.GitHubStats.ActionRefsWorkflowLockfile); n != tc.locked {
			t.Errorf("%s: %d ref(s) counted as locked, want %d", tc.name, n, tc.locked)
		}
		for _, e := range GitHubControls(conf.PlumberConfig) {
			if e.ControlName == "actionsMustBePinnedByCommitSha" {
				if got := StatusFor(e, result, len(tc.want)); got != StatusFailed {
					t.Errorf("%s: status = %q, want %q", tc.name, got, StatusFailed)
				}
			}
		}
	}
}

func TestRunGitHubAnalysisRemote_WorkflowLockfile(t *testing.T) {
	swapRemoteScan(t, func(host, owner, repo, ref string, enrich, scanMutableExec bool, progressFn githubpkg.ProgressFunc) (*ir.NormalizedPipeline, []error, error) {
		p, errs, err := remoteScanStub(host, owner, repo, ref, enrich, scanMutableExec, progressFn)
		p.Jobs = []ir.Job{
			{Name: "ci/build", Uses: []ir.Action{{Uses: "codecov/codecov-action@v5", LockedByLockfile: true}}},
			{Name: "ci/shared", ReusableWorkflowUses: "octo/shared/.github/workflows/ci.yml@v1.2.0"},
		}
		p.WorkflowLockfilePath = lockfilePath
		return p, errs, err
	})
	swapDefaultBranchFetch(t, func(host, owner, repo string) (string, error) { return "main", nil })

	result, err := RunGitHubAnalysisRemote(&configuration.Configuration{PlumberConfig: pinnedShaConfig()}, "owner", "repo", "feature-x")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := issue701Uses(result), []string{"octo/shared/.github/workflows/ci.yml@v1.2.0"}; !slices.Equal(got, want) {
		t.Errorf("ISSUE-701 on %v, want %v", got, want)
	}
	if result.GitHubStats.WorkflowLockfilePath != lockfilePath {
		t.Errorf("stats lockfile path = %q", result.GitHubStats.WorkflowLockfilePath)
	}
}
