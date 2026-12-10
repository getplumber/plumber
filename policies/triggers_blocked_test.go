package policies_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	githubpkg "github.com/getplumber/plumber/github"
	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
	"github.com/getplumber/plumber/policies"
)

// scanFixtureFiles copies the named fixture files of testdata/<code>/github
// into one workflows directory and scans it.
func scanFixtureFiles(t *testing.T, code, dir string, names ...string) *ir.NormalizedPipeline {
	t.Helper()
	tmp := t.TempDir()
	wfDir := filepath.Join(tmp, ".github", "workflows")
	if err := os.MkdirAll(wfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join("testdata", code, "github", dir)
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatalf("read fixture: %v", err)
		}
		if err := os.WriteFile(filepath.Join(wfDir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pipeline, _, err := githubpkg.ScanGitHubWorkflowsWithProgress("owner/repo", "main", tmp, "", false, true, nil)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	return pipeline
}

// findingOf evaluates the pipeline and returns the one finding of code.
func findingOf(t *testing.T, pipeline *ir.NormalizedPipeline, code string) opaengine.Finding {
	t.Helper()
	engine := opaengine.New()
	if err := engine.LoadFromFSFiltered(policies.FS, nil); err != nil {
		t.Fatalf("load embedded policies: %v", err)
	}
	findings, err := evaluateStrict(engine, context.Background(), pipeline, nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	var hits []opaengine.Finding
	for _, f := range findings {
		if f.Code == code {
			hits = append(hits, f)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("%s: got %d findings, want 1", code, len(hits))
	}
	return hits[0]
}

func assertBlockedFlag(t *testing.T, f opaengine.Finding, want bool, evidence string) {
	t.Helper()
	got, _ := f.Data["triggersBlocked"].(bool)
	if got != want {
		t.Fatalf("triggersBlocked = %v, want %v (Data=%+v)", f.Data["triggersBlocked"], want, f.Data)
	}
	if want && f.Data["blockedEvidence"] != evidence {
		t.Errorf("blockedEvidence = %v, want %q", f.Data["blockedEvidence"], evidence)
	}
	if !want {
		if _, set := f.Data["blockedEvidence"]; set {
			t.Errorf("blockedEvidence set without the flag: %+v", f.Data)
		}
	}
}

func TestIssue705_BlockedTriggersFlag(t *testing.T) {
	const evidence = "GitHub default rule"
	t.Run("all risky triggers blocked", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-705", "", "violation_pull_request_target_write.yml")
		for i := range p.Jobs {
			p.Jobs[i].BlockedTriggers = []string{"pull_request_target"}
			p.Jobs[i].EventPolicyEvidence = evidence
		}
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), true, evidence)
	})
	t.Run("not blocked", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-705", "", "violation_pull_request_target_write.yml")
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), false, "")
	})
	t.Run("pull_request_target blocked, issue_comment open", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-705", "", "violation_mixed_push_issue_comment.yml")
		for i := range p.Jobs {
			p.Jobs[i].Triggers = append(p.Jobs[i].Triggers, "pull_request_target")
			p.Jobs[i].BlockedTriggers = []string{"pull_request_target"}
			p.Jobs[i].EventPolicyEvidence = evidence
		}
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), false, "")
	})
	t.Run("a risky trigger left open", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-705", "", "violation_mixed_push_issue_comment.yml")
		for i := range p.Jobs {
			p.Jobs[i].BlockedTriggers = []string{"pull_request_target"}
			p.Jobs[i].EventPolicyEvidence = evidence
		}
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), false, "")
	})
}

func TestIssue705_BlockedCallerFlag(t *testing.T) {
	const evidence = `policy "no-prt" (organization)`
	warm := func(t *testing.T) (*ir.NormalizedPipeline, *ir.Job) {
		p := scanFixtureFiles(t, "ISSUE-705", "reusable_low_trust_caller", "caller.yml", "warm.yml")
		for i := range p.Jobs {
			if len(p.Jobs[i].Callers) > 0 {
				return p, &p.Jobs[i]
			}
		}
		t.Fatal("no job with callers")
		return nil, nil
	}
	t.Run("caller blocked", func(t *testing.T) {
		p, job := warm(t)
		job.Callers[0].BlockedTriggers = []string{"issue_comment"}
		job.Callers[0].EventPolicyEvidence = evidence
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), true, evidence)
	})
	t.Run("caller not blocked", func(t *testing.T) {
		p, _ := warm(t)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), false, "")
	})
	t.Run("a second caller left open", func(t *testing.T) {
		p, job := warm(t)
		job.Callers[0].BlockedTriggers = []string{"issue_comment"}
		job.Callers[0].EventPolicyEvidence = evidence
		open := job.Callers[0]
		open.Job = "other"
		open.BlockedTriggers = nil
		open.EventPolicyEvidence = ""
		job.Callers = append(job.Callers, open)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), false, "")
	})
}

func TestIssue802_UpstreamBlockedFlag(t *testing.T) {
	const evidence = "GitHub default rule"
	block := func(p *ir.NormalizedPipeline) {
		for i := range p.Jobs {
			if p.Jobs[i].WorkflowName == "CI" {
				p.Jobs[i].BlockedTriggers = []string{"pull_request_target"}
				p.Jobs[i].EventPolicyEvidence = evidence
			}
		}
	}
	t.Run("upstream on pull_request_target only, blocked", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-802", "workflow_run_upstream_prt_only", "ci.yml", "post.yml")
		block(p)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-802"), true, evidence)
	})
	t.Run("upstream on pull_request_target only, not blocked", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-802", "workflow_run_upstream_prt_only", "ci.yml", "post.yml")
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-802"), false, "")
	})
	t.Run("a second upstream on push only", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-802", "workflow_run_upstream_prt_and_push", "ci.yml", "build.yml", "post.yml")
		block(p)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-802"), true, evidence)
	})
	t.Run("upstream also on pull_request", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-802", "workflow_run_upstream_prt_and_pr", "ci.yml", "post.yml")
		block(p)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-802"), false, "")
	})
	t.Run("upstream on pull_request", func(t *testing.T) {
		p := scanFixtureFiles(t, "ISSUE-802", "workflow_run_upstream_pr", "ci.yml", "post.yml")
		block(p)
		assertBlockedFlag(t, findingOf(t, p, "ISSUE-802"), false, "")
	})
}

// top.yml (pull_request_target) calls mid.yml, which also runs on
// pull_request_target of its own and calls leaf.yml, the cache writer. The
// leaf's finding is flagged only when both top.yml and mid.yml block the
// event: mid.yml's own allowed run reaches the leaf with the cache token.
func TestIssue705_CallerFlagThroughMiddleWithOwnTrigger(t *testing.T) {
	prt := []string{"pull_request_target"}
	policy := func(name, file string, blocked bool) ir.ActionsPolicy {
		allowed := prt
		if blocked {
			allowed = []string{"push"}
		}
		return ir.ActionsPolicy{Name: name, SourceType: "Repository", Enforcement: "active", HasEventRule: true,
			AllowedEvents: allowed, IncludePaths: []string{".github/workflows/" + file}}
	}
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name                   string
		topBlocked, midBlocked bool
		flagged                bool
	}{
		{"top allowed, mid blocked", false, true, false},
		{"top blocked, mid allowed", true, false, false},
		{"both blocked", true, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := scanFixtureFiles(t, "ISSUE-705", "reusable_own_trigger_middle", "top.yml", "mid.yml", "leaf.yml")
			p.Visibility = ir.VisibilityPublic
			p.ActionsPoliciesKnown, p.ActionsPoliciesChecked = true, true
			p.ActionsPolicies = []ir.ActionsPolicy{policy("top", "top.yml", tc.topBlocked), policy("mid", "mid.yml", tc.midBlocked)}
			ir.ApplyEventPolicies(p, true, now)
			assertBlockedFlag(t, findingOf(t, p, "ISSUE-705"), tc.flagged, `policy "top" (repository)`)
		})
	}
}
