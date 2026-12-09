package control

import (
	"testing"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
	"github.com/getplumber/plumber/internal/ir"
)

// A finding on a job whose pull_request_target status Plumber could not
// check carries the unknown note, its severity data untouched. A finding
// already downgraded, a code outside the set and a job with nothing
// unverified carry none.
func TestMarkEventPolicyNotes(t *testing.T) {
	p := &ir.NormalizedPipeline{Jobs: []ir.Job{
		{Name: "ci/cloud", UnverifiedTriggers: []string{"pull_request_target"}},
		{Name: "ci/other"},
	}}
	noted := entryFinding("ISSUE-804", "ci/cloud", "github.event.pull_request.head.sha")
	low := finding("ISSUE-804", "ci/cloud", map[string]any{"occurrenceSeverity": string(SeverityLow)})
	outside := finding("ISSUE-102", "ci/cloud", nil)
	clean := entryFinding("ISSUE-804", "ci/other", "github.event.pull_request.head.sha")
	findings := []opaengine.Finding{noted, low, outside, clean}
	markEventPolicyNotes(findings, p)

	if got := findings[0].Data["eventPolicyNote"]; got != ir.UnverifiedNote {
		t.Errorf("note = %v, want %q", got, ir.UnverifiedNote)
	}
	if _, has := findings[0].Data["occurrenceSeverity"]; has {
		t.Errorf("severity data touched: %+v", findings[0].Data)
	}
	for i, name := range map[int]string{1: "downgraded", 2: "ISSUE-102", 3: "clean job"} {
		if _, has := findings[i].Data["eventPolicyNote"]; has {
			t.Errorf("%s finding carries a note", name)
		}
	}
	markEventPolicyNotes(findings, nil)
}

func TestMarkEventPolicyNotesCoversTheEntryCodes(t *testing.T) {
	p := &ir.NormalizedPipeline{Jobs: []ir.Job{{Name: "ci/cloud", UnverifiedTriggers: []string{"pull_request_target"}}}}
	for _, code := range []string{"ISSUE-804", "ISSUE-802", "ISSUE-207", "ISSUE-209", "ISSUE-213", "ISSUE-705"} {
		findings := []opaengine.Finding{{Code: code, Job: "ci/cloud"}}
		markEventPolicyNotes(findings, p)
		if findings[0].Data["eventPolicyNote"] != ir.UnverifiedNote {
			t.Errorf("%s: data = %+v", code, findings[0].Data)
		}
	}
}
