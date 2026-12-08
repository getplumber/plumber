package control

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/platform"
)

// tagLaneRun runs a platform-mode analysis against the inventory fixture with
// tagMustBeProtected configured for namePatterns ["v*"], the tag_protection
// lane set as given, and returns the result plus every request the fake
// GitLab saw.
func tagLaneRun(t *testing.T, lane *platform.SnapshotTagProtection, degraded bool) (*AnalysisResult, []string) {
	t.Helper()
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567"}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	conf := inventoryConf(t, srv.URL)
	conf.PlumberConfig.GitLab.Controls.TagMustBeProtected.NamePatterns = []string{"v*"}
	run := platformSnapshot(t, rec.sha)
	run.Context.Snapshot.Data.TagProtection = lane
	if degraded {
		run.Context.Snapshot.Data.DegradedFields = []string{platform.DegradedFieldTagProtection}
	}
	conf.PlatformRun = run

	result, err := RunAnalysis(conf)
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	return result, rec.ledger()
}

func issue510Count(r *AnalysisResult) int {
	n := 0
	for _, f := range r.Findings {
		if f.Code == "ISSUE-510" {
			n++
		}
	}
	return n
}

func assertNoTagRequests(t *testing.T, ledger []string) {
	t.Helper()
	for _, line := range ledger {
		if strings.Contains(line, "/protected_tags") || strings.Contains(line, "/repository/tags") {
			t.Errorf("a platform run must never ask GitLab for the tags: %s", line)
		}
	}
}

// Invariant I1 (one engine): the served lane feeds the same rule a standalone
// run uses. A protected tag on "release-*" does not cover the configured
// "v*", so ISSUE-510 fires, with no tag request leaving the runner.
func TestPlatformRunWithTagLaneServedRaisesIssue510(t *testing.T) {
	result, ledger := tagLaneRun(t, &platform.SnapshotTagProtection{
		Tags: []string{"v1.0.0"},
		Protections: []platform.SnapshotTagProtectionRule{{
			Name:               "release-*",
			CreateAccessLevels: []platform.SnapshotTagCreateAccessLevel{{AccessLevel: 40, AccessLevelDescription: "Maintainers"}},
		}},
	}, false)

	assertNoTagRequests(t, ledger)
	if got := issue510Count(result); got != 1 {
		t.Fatalf("ISSUE-510 findings = %d, want 1 (findings: %+v)", got, result.Findings)
	}
	if reason, marked := result.NotEvaluable[controlTagMustBeProtected]; marked {
		t.Errorf("a served lane must not mark the control not evaluable, got %q", reason)
	}
}

// A served lane whose protected tag covers the pattern is a pass, not a gap.
func TestPlatformRunWithTagLaneServedAndProtectedIsClean(t *testing.T) {
	result, _ := tagLaneRun(t, &platform.SnapshotTagProtection{
		Tags: []string{"v1.0.0"},
		Protections: []platform.SnapshotTagProtectionRule{{
			Name:               "v*",
			CreateAccessLevels: []platform.SnapshotTagCreateAccessLevel{{AccessLevel: 40, AccessLevelDescription: "Maintainers"}},
		}},
	}, false)
	if got := issue510Count(result); got != 0 {
		t.Errorf("ISSUE-510 findings = %d, want 0", got)
	}
	if reason, marked := result.NotEvaluable[controlTagMustBeProtected]; marked {
		t.Errorf("a served lane must not mark the control not evaluable, got %q", reason)
	}
	// Zero findings alone would also come from a reader that returned nothing: the status says
	// the control was evaluated and passed, not that it was skipped.
	if got := StatusFor(ControlEntry{ControlName: controlTagMustBeProtected}, result, 0); got != StatusPassed {
		t.Errorf("StatusFor = %q, want %q (the served lane must be evaluated)", got, StatusPassed)
	}
	if tp := result.evaluatedPipeline().TagProtectionOrNil(); tp == nil || !tp.Known {
		t.Errorf("the evaluated pipeline must carry a Known tag protection read from the lane, got %+v", tp)
	}
}

// A project with a tag and no protected tag, served as empty protections, is
// a determined answer: the pattern is unprotected.
func TestPlatformRunWithTagLaneOfEmptyProtectionsRaisesIssue510(t *testing.T) {
	result, _ := tagLaneRun(t, &platform.SnapshotTagProtection{
		Tags:        []string{"v1.0.0"},
		Protections: []platform.SnapshotTagProtectionRule{},
	}, false)
	if got := issue510Count(result); got != 1 {
		t.Fatalf("ISSUE-510 findings = %d, want 1", got)
	}
}

// A platform that predates the lane: lane_not_served, no finding, no request.
func TestPlatformRunWithoutTagLaneIsLaneNotServed(t *testing.T) {
	result, ledger := tagLaneRun(t, nil, false)
	assertNoTagRequests(t, ledger)
	if got := result.NotEvaluable[controlTagMustBeProtected]; got != ReasonLaneNotServed {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlTagMustBeProtected, got, ReasonLaneNotServed)
	}
	if got := issue510Count(result); got != 0 {
		t.Errorf("ISSUE-510 findings = %d, want 0 without the lane", got)
	}
}

// A lane the platform reports as a failed collection: snapshot_lane_degraded,
// no finding, one reason (not a second, contradictory mark).
func TestPlatformRunWithDegradedTagLaneIsSnapshotLaneDegraded(t *testing.T) {
	result, ledger := tagLaneRun(t, nil, true)
	assertNoTagRequests(t, ledger)
	if got := result.NotEvaluable[controlTagMustBeProtected]; got != ReasonSnapshotLaneDegraded {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlTagMustBeProtected, got, ReasonSnapshotLaneDegraded)
	}
	if got := issue510Count(result); got != 0 {
		t.Errorf("ISSUE-510 findings = %d, want 0 with a degraded lane", got)
	}
}

// A carried previous value beside the degraded identifier is not served
// either: the identifier wins.
func TestPlatformRunWithDegradedTagLaneIgnoresAStaleValueBesideTheIdentifier(t *testing.T) {
	result, _ := tagLaneRun(t, &platform.SnapshotTagProtection{Tags: []string{"v1.0.0"}}, true)
	if got := result.NotEvaluable[controlTagMustBeProtected]; got != ReasonSnapshotLaneDegraded {
		t.Errorf("NotEvaluable[%s] = %q, want %q", controlTagMustBeProtected, got, ReasonSnapshotLaneDegraded)
	}
	if got := issue510Count(result); got != 0 {
		t.Errorf("ISSUE-510 findings = %d, want 0", got)
	}
}

// Standalone is unchanged: the collector still reads the provider (the fake
// answers empty listings), and the lane bookkeeping does not apply.
func TestStandaloneRunStillCollectsTagProtection(t *testing.T) {
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567"}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	conf := inventoryConf(t, srv.URL)
	conf.PlumberConfig.GitLab.Controls.TagMustBeProtected.NamePatterns = []string{"v*"}
	result, err := RunAnalysis(conf)
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	asked := false
	for _, line := range rec.ledger() {
		if strings.Contains(line, "/protected_tags") {
			asked = true
		}
	}
	if !asked {
		t.Errorf("a standalone run must read the protected tags itself: %v", rec.ledger())
	}
	if reason, marked := result.NotEvaluable[controlTagMustBeProtected]; marked && (reason == ReasonLaneNotServed || reason == ReasonSnapshotLaneDegraded) {
		t.Errorf("a standalone run has no snapshot lane to be missing, got %q", reason)
	}
}

// The tag lane follows the members pattern: degraded says
// snapshot_lane_degraded, absent says lane_not_served, served marks nothing.
func TestTagProtectionLaneBookkeeping(t *testing.T) {
	entries := []ControlEntry{{ControlName: controlTagMustBeProtected}}

	t.Run("degraded", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "2", platform.DegradedFieldTagProtection))
		if got := r.NotEvaluable[controlTagMustBeProtected]; got != ReasonSnapshotLaneDegraded {
			t.Errorf("reason = %q, want %q", got, ReasonSnapshotLaneDegraded)
		}
	})
	t.Run("absent", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes(entries, runWithDegraded(t, "2"))
		if got := r.NotEvaluable[controlTagMustBeProtected]; got != ReasonLaneNotServed {
			t.Errorf("reason = %q, want %q", got, ReasonLaneNotServed)
		}
	})
	t.Run("served, empty lists included", func(t *testing.T) {
		r := &AnalysisResult{}
		run := runWithDegraded(t, "2")
		run.Context.Snapshot.Data.TagProtection = &platform.SnapshotTagProtection{}
		r.MarkDegradedSnapshotLanes(entries, run)
		if _, marked := r.NotEvaluable[controlTagMustBeProtected]; marked {
			t.Errorf("a served lane must not be marked: %v", r.NotEvaluable)
		}
	})
	t.Run("disabled control says nothing", func(t *testing.T) {
		r := &AnalysisResult{}
		r.MarkDegradedSnapshotLanes([]ControlEntry{{ControlName: controlTagMustBeProtected, Skipped: true}}, runWithDegraded(t, "2"))
		if _, marked := r.NotEvaluable[controlTagMustBeProtected]; marked {
			t.Errorf("a disabled control must not be marked: %v", r.NotEvaluable)
		}
	})
	t.Run("an uncollected standalone lane says lane_not_collected", func(t *testing.T) {
		r := &AnalysisResult{}
		MarkUncollectedLanes(r, entries, configuration.ProviderGitLab)
		if got := r.NotEvaluable[controlTagMustBeProtected]; got != ReasonLaneNotCollected {
			t.Errorf("reason = %q, want %q", got, ReasonLaneNotCollected)
		}
	})
}

// A lane the platform CARRIED from a previous pass (carried_fields.tag_protection, never in
// degraded_fields under ruling R1) reads as present, exactly like the other carried lanes.
func TestPlatformRunWithCarriedTagLaneIsEvaluated(t *testing.T) {
	rec := &gitlabRecorder{sha: "0123456789abcdef0123456789abcdef01234567"}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	conf := inventoryConf(t, srv.URL)
	conf.PlumberConfig.GitLab.Controls.TagMustBeProtected.NamePatterns = []string{"v*"}
	run := platformSnapshot(t, rec.sha)
	run.Context.Snapshot.Data.TagProtection = &platform.SnapshotTagProtection{
		Tags:        []string{"v1.0.0"},
		Protections: []platform.SnapshotTagProtectionRule{},
	}
	run.Context.Snapshot.Data.CarriedFields = map[string]time.Time{platform.DegradedFieldTagProtection: time.Now().Add(-time.Hour)}
	conf.PlatformRun = run
	result, err := RunAnalysis(conf)
	if err != nil {
		t.Fatalf("analysis failed: %v", err)
	}
	if got := issue510Count(result); got != 1 {
		t.Errorf("ISSUE-510 findings = %d, want 1 from the carried lane", got)
	}
	if reason, marked := result.NotEvaluable[controlTagMustBeProtected]; marked {
		t.Errorf("a carried lane must read as present, got not evaluable %q", reason)
	}
}
