package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLookupLabel(t *testing.T) {
	t.Parallel()
	type want struct {
		label Label
		ok    bool
	}
	tests := []struct {
		name, id string
		want     want
	}{
		{name: "OWASP", id: "CICD-SEC-2", want: want{ok: true, label: Label{ID: "CICD-SEC-2", Name: "Inadequate Identity and Access Management", URL: "https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-02-Inadequate-Identity-And-Access-Management"}}},
		{name: "CWE", id: "CWE-494", want: want{ok: true, label: Label{ID: "CWE-494", Name: "Download of Code Without Integrity Check", URL: "https://cwe.mitre.org/data/definitions/494.html"}}},
		{name: "unknown", id: "CWE-1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			label, ok := LookupLabel(tt.id)
			assert.Equal(t, tt.want, want{label: label, ok: ok})
		})
	}
}

func TestIssueLabels(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		issue Issue
		want  []string
	}{
		{name: "both", issue: Issue{OWASP: "CICD-SEC-3", CWE: "CWE-494"}, want: []string{"CICD-SEC-3", "CWE-494"}},
		{name: "one", issue: Issue{OWASP: "CICD-SEC-3"}, want: []string{"CICD-SEC-3"}},
		{name: "none", want: []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.issue.Labels())
		})
	}
}
