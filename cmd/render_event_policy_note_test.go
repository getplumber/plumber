package cmd

import (
	"bytes"
	"strings"
	"testing"

	opaengine "github.com/getplumber/plumber/internal/engine/opa"
)

// A finding carrying the unknown note (control.markEventPolicyNotes, Data
// "eventPolicyNote") prints it right after the location line.
func TestEventPolicyNotePrintsAfterTheLocation(t *testing.T) {
	const note = "Plumber couldn't read this repository's Actions policies"
	findings := []opaengine.Finding{
		{Code: "ISSUE-804", Job: "ci/open", Data: map[string]any{"eventPolicyNote": note}},
		{Code: "ISSUE-804", Job: "ci/other"},
	}
	_, items := findingsToItems(findings, nil, false, "", nil)
	if items[0].EventPolicyNote != note || items[1].EventPolicyNote != "" {
		t.Fatalf("notes = %q, %q", items[0].EventPolicyNote, items[1].EventPolicyNote)
	}
	var buf bytes.Buffer
	f := items[0]
	f.Location = ".github/workflows/ci.yml:9"
	renderFindingBlock(&buf, f, "  ", "")
	out := buf.String()
	loc, n := strings.Index(out, ".github/workflows/ci.yml:9"), strings.Index(out, note)
	if loc < 0 || n < loc {
		t.Errorf("the note must print after the location line: %s", out)
	}
}
