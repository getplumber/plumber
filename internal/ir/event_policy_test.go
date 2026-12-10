package ir

import (
	"reflect"
	"testing"
	"time"
)

const testWorkflowPath = ".github/workflows/a.yml"

func evPolicy(name, enforcement string, hasRule bool, allowed ...string) ActionsPolicy {
	return ActionsPolicy{Name: name, SourceType: "Repository", Enforcement: enforcement, HasEventRule: hasRule, AllowedEvents: allowed}
}

func TestResolveEvent(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		policies []ActionsPolicy
		known    bool
		public   bool
		status   string
		evidence string
	}{
		{"active policy allows", []ActionsPolicy{evPolicy("p", "active", true, "pull_request_target")}, true, true, "allowed", `policy "p" (repository)`},
		{"active policy omits", []ActionsPolicy{evPolicy("p", "active", true, "push")}, true, true, "blocked", `policy "p" (repository)`},
		{"two policies, one omits", []ActionsPolicy{evPolicy("a", "active", true, "pull_request_target"), evPolicy("b", "active", true, "push")}, true, true, "blocked", `policy "b" (repository)`},
		{"default rule", nil, true, true, "blocked", "GitHub default rule"},
		{"private, none", nil, true, false, "unknown", ""},
		{"evaluate only", []ActionsPolicy{evPolicy("p", "evaluate", true, "push")}, true, true, "unknown", ""},
		{"disabled only", []ActionsPolicy{evPolicy("p", "disabled", true, "push")}, true, true, "unknown", ""},
		{"actor-only active keeps the default rule", []ActionsPolicy{evPolicy("p", "active", false)}, true, true, "blocked", "GitHub default rule"},
		{"event policy on another file lifts the default rule", []ActionsPolicy{onPath(evPolicy("p", "active", true, "pull_request_target"), ".github/workflows/other.yml")}, true, true, "unknown", ""},
		{"disabled event policy on another file lifts the default rule", []ActionsPolicy{onPath(evPolicy("p", "disabled", true, "push"), ".github/workflows/other.yml")}, true, true, "unknown", ""},
		{"rule-less policy on the file keeps the default rule", []ActionsPolicy{onPath(evPolicy("p", "active", false), testWorkflowPath)}, true, true, "blocked", "GitHub default rule"},
		{"unreadable", nil, false, true, "unknown", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveEvent(tc.policies, tc.known, tc.public, true, now, testWorkflowPath, "pull_request_target")
			if got.Status != tc.status || got.Evidence != tc.evidence {
				t.Fatalf("got %+v, want status %q evidence %q", got, tc.status, tc.evidence)
			}
		})
	}
}

func TestResolveEvent_BeforeEnforcement(t *testing.T) {
	now := time.Date(2026, 12, 1, 23, 59, 59, 0, time.UTC)
	got := resolveEvent(nil, true, true, true, now, testWorkflowPath, "pull_request_target")
	if got.Status != "unknown" {
		t.Fatalf("got %+v, want unknown", got)
	}
}

func TestResolveEvent_EnterpriseServer(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	got := resolveEvent(nil, true, true, false, now, testWorkflowPath, "pull_request_target")
	if got.Status != "unknown" {
		t.Fatalf("got %+v, want unknown", got)
	}
}

// An active event policy that excludes every workflow decides for no file,
// yet it lifts GitHub's default rule for the whole repository.
func TestResolveEvent_ExcludedEventPolicyLiftsDefault(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	p := evPolicy("p", "active", true, "push")
	p.IncludePaths = []string{"~ALL"}
	p.ExcludePaths = []string{".github/workflows/**"}
	got := resolveEvent([]ActionsPolicy{p}, true, true, true, now, testWorkflowPath, "pull_request_target")
	if got.Status != "unknown" {
		t.Fatalf("got %+v, want unknown", got)
	}
}

func onPath(p ActionsPolicy, include string) ActionsPolicy {
	p.IncludePaths = []string{include}
	return p
}

func TestPolicyApplies_Globs(t *testing.T) {
	tests := []struct {
		name             string
		include, exclude []string
		path             string
		want             bool
	}{
		{"empty include matches all", nil, nil, ".github/workflows/ci.yml", true},
		{"~ALL matches all", []string{"~ALL"}, nil, ".github/workflows/sub/ci.yml", true},
		{"single star segment", []string{".github/workflows/*.yml"}, nil, ".github/workflows/ci.yml", true},
		{"single star not nested", []string{".github/workflows/*.yml"}, nil, ".github/workflows/sub/ci.yml", false},
		{"double star nested", []string{".github/workflows/**"}, nil, ".github/workflows/sub/ci.yml", true},
		{"double star flat", []string{".github/workflows/**"}, nil, ".github/workflows/ci.yml", true},
		{"exclude wins", []string{".github/workflows/*.yml"}, []string{".github/workflows/ci.yml"}, ".github/workflows/ci.yml", false},
		{"case sensitive", []string{".github/workflows/CI.yml"}, nil, ".github/workflows/ci.yml", false},
		{"no include match", []string{".github/workflows/x.yml"}, nil, ".github/workflows/ci.yml", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := ActionsPolicy{IncludePaths: tc.include, ExcludePaths: tc.exclude}
			if got := policyApplies(p, tc.path); got != tc.want {
				t.Fatalf("policyApplies = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestApplyEventPolicies(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	build := func() *NormalizedPipeline {
		return &NormalizedPipeline{
			Visibility:             VisibilityPublic,
			ActionsPoliciesKnown:   true,
			ActionsPoliciesChecked: true,
			Jobs: []Job{
				{Name: "ci/build", OriginFile: "/tmp/x/.github/workflows/a.yml", Triggers: []string{"pull_request_target", "issue_comment"}},
				{Name: "ci/plain", OriginFile: "/tmp/x/.github/workflows/b.yml", Triggers: []string{"push"}},
				{Name: "lib/run", OriginFile: "/tmp/x/.github/workflows/lib.yml", Triggers: []string{"workflow_call"},
					Callers: []ReusableCaller{{Job: "ci/build", Triggers: []string{"pull_request_target"}}}},
			},
		}
	}

	t.Run("blocked", func(t *testing.T) {
		p := build()
		ApplyEventPolicies(p, true, now)
		j := p.Jobs[0]
		if !reflect.DeepEqual(j.BlockedTriggers, []string{"pull_request_target"}) || j.EventPolicyEvidence != "GitHub default rule" {
			t.Fatalf("job = %+v", j)
		}
		if len(p.Jobs[1].BlockedTriggers) != 0 || p.Jobs[1].EventPolicyEvidence != "" {
			t.Fatalf("untriggered job touched: %+v", p.Jobs[1])
		}
		if !reflect.DeepEqual(p.Jobs[2].Callers[0].BlockedTriggers, []string{"pull_request_target"}) {
			t.Fatalf("caller = %+v", p.Jobs[2].Callers[0])
		}
	})

	t.Run("unreadable on public repo", func(t *testing.T) {
		p := build()
		p.ActionsPoliciesKnown = false
		ApplyEventPolicies(p, true, now)
		if !reflect.DeepEqual(p.Jobs[0].UnverifiedTriggers, []string{"pull_request_target"}) || len(p.Jobs[0].BlockedTriggers) != 0 {
			t.Fatalf("job = %+v", p.Jobs[0])
		}
		if len(p.Jobs[1].UnverifiedTriggers) != 0 {
			t.Fatalf("untriggered job touched: %+v", p.Jobs[1])
		}
	})

	t.Run("lane not run", func(t *testing.T) {
		p := build()
		p.ActionsPoliciesKnown = false
		p.ActionsPoliciesChecked = false
		ApplyEventPolicies(p, true, now)
		if len(p.Jobs[0].UnverifiedTriggers) != 0 || len(p.Jobs[0].BlockedTriggers) != 0 {
			t.Fatalf("job = %+v", p.Jobs[0])
		}
	})

	t.Run("readable but undecided", func(t *testing.T) {
		p := build()
		ApplyEventPolicies(p, true, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		if len(p.Jobs[0].UnverifiedTriggers) != 0 || len(p.Jobs[0].BlockedTriggers) != 0 {
			t.Fatalf("job = %+v", p.Jobs[0])
		}
		p = build()
		p.ActionsPolicies = []ActionsPolicy{evPolicy("p", "evaluate", true, "push")}
		ApplyEventPolicies(p, true, now)
		if len(p.Jobs[0].UnverifiedTriggers) != 0 || len(p.Jobs[0].BlockedTriggers) != 0 {
			t.Fatalf("job = %+v", p.Jobs[0])
		}
	})
}

func TestResolveEvent_EnforcementBoundary(t *testing.T) {
	got := resolveEvent(nil, true, true, true, pullRequestTargetDefaultBlock(), testWorkflowPath, "pull_request_target")
	if got.Status != "blocked" || got.Evidence != "GitHub default rule" {
		t.Fatalf("got %+v, want blocked by default rule", got)
	}
}

func TestApplyEventPolicies_UnverifiedNeedsGitHubDotCom(t *testing.T) {
	p := &NormalizedPipeline{
		Visibility:             VisibilityPublic,
		ActionsPoliciesChecked: true,
		Jobs:                   []Job{{Name: "ci/build", OriginFile: ".github/workflows/a.yml", Triggers: []string{"pull_request_target"}}},
	}
	ApplyEventPolicies(p, false, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC))
	if len(p.Jobs[0].UnverifiedTriggers) != 0 {
		t.Fatalf("job = %+v", p.Jobs[0])
	}
}

// chainPipeline: top/a and other/b run on pull_request_target and call
// mid/x, which calls leaf/y. A policy blocks top.yml; other.yml is blocked
// only when blockOther is set, else an active policy allows it.
func chainPipeline(blockOther bool) *NormalizedPipeline {
	prt := []string{"pull_request_target"}
	topFile, otherFile := ".github/workflows/top.yml", ".github/workflows/other.yml"
	policies := []ActionsPolicy{{Name: "p", SourceType: "Repository", Enforcement: "active", HasEventRule: true,
		AllowedEvents: []string{"push"}, IncludePaths: []string{topFile}}}
	allowed := []string{"pull_request_target"}
	if blockOther {
		allowed = []string{"push"}
	}
	policies = append(policies, ActionsPolicy{Name: "q", SourceType: "Repository", Enforcement: "active", HasEventRule: true,
		AllowedEvents: allowed, IncludePaths: []string{otherFile}})
	return &NormalizedPipeline{
		Visibility:             VisibilityPublic,
		ActionsPoliciesKnown:   true,
		ActionsPoliciesChecked: true,
		ActionsPolicies:        policies,
		Jobs: []Job{
			{Name: "top/a", OriginFile: topFile, Triggers: prt},
			{Name: "other/b", OriginFile: otherFile, Triggers: prt},
			{Name: "mid/x", OriginFile: ".github/workflows/mid.yml", Triggers: []string{"workflow_call"},
				Callers: []ReusableCaller{{Job: "top/a", Triggers: prt}}},
			{Name: "leaf/y", OriginFile: ".github/workflows/leaf.yml", Triggers: []string{"workflow_call"},
				Callers: []ReusableCaller{{Job: "mid/x", Triggers: prt}}},
		},
	}
}

func TestApplyEventPolicies_ChainedCallers(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	p := chainPipeline(false)
	ApplyEventPolicies(p, true, now)
	if got := p.Jobs[3].Callers[0].BlockedTriggers; !reflect.DeepEqual(got, []string{"pull_request_target"}) {
		t.Fatalf("leaf caller = %v", got)
	}
	if got := p.Jobs[2].Callers[0].BlockedTriggers; !reflect.DeepEqual(got, []string{"pull_request_target"}) {
		t.Fatalf("mid caller = %v", got)
	}
	want := `policy "p" (repository)`
	if got := p.Jobs[3].Callers[0].EventPolicyEvidence; got != want {
		t.Fatalf("leaf caller evidence = %q, want %q", got, want)
	}
	if got := p.Jobs[2].Callers[0].EventPolicyEvidence; got != want {
		t.Fatalf("mid caller evidence = %q, want %q", got, want)
	}
}

func TestApplyEventPolicies_MidCalledFromTwoTops(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	for _, blockOther := range []bool{false, true} {
		p := chainPipeline(blockOther)
		p.Jobs[2].Callers = append(p.Jobs[2].Callers, ReusableCaller{Job: "other/b", Triggers: []string{"pull_request_target"}})
		ApplyEventPolicies(p, true, now)
		got := p.Jobs[3].Callers[0].BlockedTriggers
		if blockOther && !reflect.DeepEqual(got, []string{"pull_request_target"}) {
			t.Fatalf("both blocked: leaf caller = %v", got)
		}
		if !blockOther && len(got) != 0 {
			t.Fatalf("one blocked: leaf caller = %v, want none", got)
		}
	}
}

// ownTriggerChain: top/a runs on pull_request_target and calls mid/x;
// mid/x runs on pull_request_target of its own as well as workflow_call,
// and calls leaf/y. One active policy per file decides top.yml and mid.yml.
func ownTriggerChain(topBlocked, midBlocked bool) *NormalizedPipeline {
	prt := []string{"pull_request_target"}
	allowed := func(blocked bool) []string {
		if blocked {
			return []string{"push"}
		}
		return prt
	}
	return &NormalizedPipeline{
		Provider:               ProviderGitHub,
		Visibility:             VisibilityPublic,
		ActionsPoliciesKnown:   true,
		ActionsPoliciesChecked: true,
		ActionsPolicies: []ActionsPolicy{
			{Name: "top", SourceType: "Repository", Enforcement: "active", HasEventRule: true,
				AllowedEvents: allowed(topBlocked), IncludePaths: []string{".github/workflows/top.yml"}},
			{Name: "mid", SourceType: "Repository", Enforcement: "active", HasEventRule: true,
				AllowedEvents: allowed(midBlocked), IncludePaths: []string{".github/workflows/mid.yml"}},
		},
		Jobs: []Job{
			{Name: "top/a", OriginFile: ".github/workflows/top.yml", Triggers: prt},
			{Name: "mid/x", OriginFile: ".github/workflows/mid.yml", Triggers: []string{"pull_request_target", "workflow_call"},
				Callers: []ReusableCaller{{Job: "top/a", Triggers: prt}}},
			{Name: "leaf/y", OriginFile: ".github/workflows/leaf.yml", Triggers: []string{"workflow_call"},
				Callers: []ReusableCaller{{Job: "mid/x", Triggers: prt}}},
		},
	}
}

// A reusable job that also runs on pull_request_target of its own passes
// "blocked" down to its callees only when its own file blocks the event as
// well as every caller's.
func TestApplyEventPolicies_CalleeOfJobWithOwnTrigger(t *testing.T) {
	now := time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)
	prt := []string{"pull_request_target"}
	tests := []struct {
		name                   string
		topBlocked, midBlocked bool
		midCaller, leafCaller  []string
	}{
		{"top allowed, mid blocked", false, true, nil, nil},
		{"top blocked, mid allowed", true, false, prt, nil},
		{"both blocked", true, true, prt, prt},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := ownTriggerChain(tc.topBlocked, tc.midBlocked)
			ApplyEventPolicies(p, true, now)
			if got := p.Jobs[1].Callers[0].BlockedTriggers; !reflect.DeepEqual(got, tc.midCaller) {
				t.Errorf("mid caller = %v, want %v", got, tc.midCaller)
			}
			if got := p.Jobs[2].Callers[0].BlockedTriggers; !reflect.DeepEqual(got, tc.leafCaller) {
				t.Errorf("leaf caller = %v, want %v", got, tc.leafCaller)
			}
		})
	}
}
