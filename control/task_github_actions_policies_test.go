package control

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/configuration"
	githubpkg "github.com/getplumber/plumber/github"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/sirupsen/logrus"
)

// blockingPolicies is an active policy that allows only push, so the
// result never depends on the scan date.
func blockingPolicies() []ir.ActionsPolicy {
	return []ir.ActionsPolicy{{
		Name: "no-prt", SourceType: "Repository", Enforcement: "active",
		HasEventRule: true, AllowedEvents: []string{"push"},
	}}
}

func swapActionsPoliciesFetch(t *testing.T, fn func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error)) {
	t.Helper()
	orig := fetchGitHubActionsPolicies
	fetchGitHubActionsPolicies = fn
	t.Cleanup(func() { fetchGitHubActionsPolicies = orig })
}

func swapVisibilityFetch(t *testing.T, vis string) {
	t.Helper()
	orig := fetchGitHubVisibility
	fetchGitHubVisibility = func(host, owner, repo string) (string, string) { return vis, "" }
	t.Cleanup(func() { fetchGitHubVisibility = orig })
}

// laneRan stands for a lane that ran: TestMain sets
// PLUMBER_DISABLE_GITHUB_API for the package, so lift it for the test.
func laneRan(t *testing.T) {
	t.Helper()
	t.Setenv(githubpkg.EnvDisableGitHubAPI, "")
}

func TestEnrichGitHubActionsPolicies_SetsFieldsAndBlocks(t *testing.T) {
	laneRan(t)
	swapActionsPoliciesFetch(t, func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error) {
		return blockingPolicies(), true, nil
	})
	p := &ir.NormalizedPipeline{
		Provider:   ir.ProviderGitHub,
		Visibility: ir.VisibilityPublic,
		Jobs: []ir.Job{{
			Name: "ci/build", OriginFile: ".github/workflows/a.yml",
			Triggers: []string{"pull_request_target", "push"},
		}},
	}
	enrichGitHubActionsPolicies(logrus.NewEntry(logrus.New()), p, "", "acme", "widget")
	if !p.ActionsPoliciesKnown || !p.ActionsPoliciesChecked || len(p.ActionsPolicies) != 1 {
		t.Fatalf("pipeline fields = %+v", p)
	}
	if !reflect.DeepEqual(p.Jobs[0].BlockedTriggers, []string{"pull_request_target"}) {
		t.Fatalf("BlockedTriggers = %v", p.Jobs[0].BlockedTriggers)
	}
	if p.Jobs[0].EventPolicyEvidence != `policy "no-prt" (repository)` {
		t.Fatalf("evidence = %q", p.Jobs[0].EventPolicyEvidence)
	}
}

func TestEnrichGitHubActionsPolicies_UnreadableMarksUnverified(t *testing.T) {
	laneRan(t)
	swapActionsPoliciesFetch(t, func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error) {
		return nil, false, nil
	})
	p := &ir.NormalizedPipeline{
		Provider:   ir.ProviderGitHub,
		Visibility: ir.VisibilityPublic,
		Jobs:       []ir.Job{{Name: "ci/build", OriginFile: ".github/workflows/a.yml", Triggers: []string{"pull_request_target"}}},
	}
	enrichGitHubActionsPolicies(logrus.NewEntry(logrus.New()), p, "", "acme", "widget")
	if p.ActionsPoliciesKnown || !p.ActionsPoliciesChecked {
		t.Fatalf("known=%v checked=%v", p.ActionsPoliciesKnown, p.ActionsPoliciesChecked)
	}
	if !reflect.DeepEqual(p.Jobs[0].UnverifiedTriggers, []string{"pull_request_target"}) {
		t.Fatalf("UnverifiedTriggers = %v", p.Jobs[0].UnverifiedTriggers)
	}
}

func TestEnrichGitHubActionsPolicies_APIDisabledIsNotChecked(t *testing.T) {
	t.Setenv(githubpkg.EnvDisableGitHubAPI, "1")
	// The real seam default is used: it must not reach the network.
	p := &ir.NormalizedPipeline{
		Provider:   ir.ProviderGitHub,
		Visibility: ir.VisibilityPublic,
		Jobs:       []ir.Job{{Name: "ci/build", OriginFile: ".github/workflows/a.yml", Triggers: []string{"pull_request_target"}}},
	}
	enrichGitHubActionsPolicies(logrus.NewEntry(logrus.New()), p, "", "acme", "widget")
	if p.ActionsPoliciesChecked || p.ActionsPoliciesKnown {
		t.Fatalf("checked=%v known=%v", p.ActionsPoliciesChecked, p.ActionsPoliciesKnown)
	}
	if len(p.Jobs[0].UnverifiedTriggers) != 0 || len(p.Jobs[0].BlockedTriggers) != 0 {
		t.Fatalf("job = %+v", p.Jobs[0])
	}
}

// The remote path runs the lane: the scanned pipeline ends up with the
// blocked trigger on its job.
func TestRunGitHubAnalysisRemote_ResolvesPullRequestTarget(t *testing.T) {
	var scanned *ir.NormalizedPipeline
	swapRemoteScan(t, func(host, owner, repo, ref string, enrich, scanMutableExec bool, progressFn githubpkg.ProgressFunc) (*ir.NormalizedPipeline, []error, error) {
		p, errs, err := remoteScanStub(host, owner, repo, ref, enrich, scanMutableExec, progressFn)
		p.Jobs = []ir.Job{{Name: "ci/build", OriginFile: ".github/workflows/a.yml", Triggers: []string{"pull_request_target"}}}
		scanned = p
		return p, errs, err
	})
	swapDefaultBranchFetch(t, func(host, owner, repo string) (string, error) { return "main", nil })
	swapVisibilityFetch(t, ir.VisibilityPublic)
	swapActionsPoliciesFetch(t, func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error) {
		return blockingPolicies(), true, nil
	})

	conf := &configuration.Configuration{PlumberConfig: &configuration.PlumberConfig{}}
	if _, err := RunGitHubAnalysisRemote(conf, "owner", "repo", "main"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(scanned.Jobs[0].BlockedTriggers, []string{"pull_request_target"}) {
		t.Fatalf("BlockedTriggers = %v", scanned.Jobs[0].BlockedTriggers)
	}
}

// The local path runs the lane too. The scanned pipeline is built inside
// the scan, so this checks the fetch was reached for the repository.
func TestRunGitHubAnalysis_FetchesActionsPolicies(t *testing.T) {
	var gotOwner, gotRepo string
	swapDefaultBranchFetch(t, func(host, owner, repo string) (string, error) { return "main", nil })
	swapActionsPoliciesFetch(t, func(host, owner, repo string) ([]ir.ActionsPolicy, bool, error) {
		gotOwner, gotRepo = owner, repo
		return blockingPolicies(), true, nil
	})
	conf := &configuration.Configuration{
		ProjectPath:   "toptal/chewy",
		GitRepoRoot:   writeMinimalWorkflow(t),
		PlumberConfig: &configuration.PlumberConfig{},
	}
	if _, err := RunGitHubAnalysis(conf); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if gotOwner != "toptal" || gotRepo != "chewy" {
		t.Fatalf("fetch for %q/%q", gotOwner, gotRepo)
	}
}
