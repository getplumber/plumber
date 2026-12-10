package control

import (
	"testing"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
)

// A cache write grant the policy flagged triggersBlocked (every untrusted
// trigger blocked by an Actions policy) anchors no path, and its displayed
// severity is the downgrade, not a path tier.
func TestAFlaggedCacheWriteGrantAnchorsNoPath(t *testing.T) {
	sit := cacheSituation(nil)
	// The comment injection makes the grant reachable by anyone; the
	// grant alone anchors the cache path into the restoring job.
	if len(cachePaths(assemblePaths([]opaengine.Finding{cacheFinding(), commentInjection()}, sit))) != 1 {
		t.Fatal("fixture drifted: the unflagged grant must anchor a cache path")
	}
	f := cacheFinding()
	f.Data["triggersBlocked"] = true
	f.Data["blockedEvidence"] = "GitHub default rule"
	findings := []opaengine.Finding{f, commentInjection()}
	markGatedFindings(findings, sit)
	paths := assemblePaths(findings, sit)
	if len(cachePaths(paths)) != 0 {
		t.Fatalf("cache paths = %+v, want none", cachePaths(paths))
	}
	if got := ContextualSeverity(findings[0], paths, "main"); got != SeverityLow {
		t.Errorf("severity = %q, want low", got)
	}
}

// The same for ISSUE-802's upstream case: the workflow_run entry job is an
// outsider-gated entry, yet a flagged finding anchors no path.
func TestAFlaggedUpstreamFindingAnchorsNoPath(t *testing.T) {
	sit := gatedJob(nil)
	plain := entryFinding("ISSUE-802", "ci/cloud", "github.event.workflow_run.head_sha")
	if len(assemblePaths([]opaengine.Finding{plain}, sit)) == 0 {
		t.Fatal("fixture drifted: the unflagged finding must anchor a path")
	}
	f := entryFinding("ISSUE-802", "ci/cloud", "github.event.workflow_run.head_sha")
	f.Data = map[string]any{"triggersBlocked": true, "blockedEvidence": "GitHub default rule"}
	findings := []opaengine.Finding{f}
	markGatedFindings(findings, sit)
	paths := assemblePaths(findings, sit)
	if len(paths) != 0 {
		t.Fatalf("paths = %+v, want none", paths)
	}
	if got := ContextualSeverity(findings[0], paths, "main"); got != SeverityLow {
		t.Errorf("severity = %q, want low", got)
	}
}

// With no situation, a flagged finding is still downgraded and an
// unflagged one is left untouched.
func TestMarkGatedFindings_NilSituation(t *testing.T) {
	flagged := opaengine.Finding{Code: "ISSUE-705", Job: "ci/cloud", Data: map[string]any{"triggersBlocked": true, "blockedEvidence": "GitHub default rule"}}
	plain := entryFinding("ISSUE-207", "ci/cloud", "github.event.pull_request.title")
	findings := []opaengine.Finding{flagged, plain}
	markGatedFindings(findings, nil)
	if findings[0].Data["occurrenceSeverity"] != string(SeverityLow) || findings[0].Data["gateNote"] != ir.BlockedNote("GitHub default rule") {
		t.Errorf("flagged data = %+v, want low and the blocked note", findings[0].Data)
	}
	if _, set := findings[1].Data["occurrenceSeverity"]; set {
		t.Errorf("unflagged data = %+v, want untouched", findings[1].Data)
	}
}
