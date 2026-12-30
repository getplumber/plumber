package catalog

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func issueCodes(issues []Issue) []string {
	var codes []string
	for _, issue := range issues {
		codes = append(codes, issue.Code)
	}
	return codes
}

func TestControlJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		json string
	}
	tests := []struct {
		name    string
		control Control
		want    want
	}{
		{
			name: "every field",
			control: Control{Name: "ci.image", Analyzer: "gitlab", Description: "Images.", Issues: []Issue{{
				Code: "GL-CI-IMAGE-1", OldCode: "ISSUE-1", Setting: "tags", RequiresTier: TierPremium,
				Severity: SeverityLow, Title: "Title", Fix: "Do it", Description: "Description", Remediation: "Fix",
				NestedRemediation: "Nested fix", DocURL: "https://example.com", Role: RoleEntry, EntryKind: EntryPRTarget,
			}}},
			want: want{json: `{"name": "ci.image", "analyzer": "gitlab", "description": "Images.", "issues": [{
				"code": "GL-CI-IMAGE-1", "oldCode": "ISSUE-1", "setting": "tags", "requiresTier": "premium",
				"severity": "low", "title": "Title", "description": "Description", "remediation": "Fix",
				"nestedRemediation": "Nested fix", "fix": "Do it", "docUrl": "https://example.com", "role": "entry", "entryKind": "pr_target"
			}]}`},
		},
		{
			name:    "optional fields left out",
			control: Control{Issues: []Issue{{}}},
			want: want{json: `{"name": "", "analyzer": "", "description": "", "issues": [{
				"code": "", "setting": "", "severity": "", "title": "", "description": "",
				"remediation": "", "fix": "", "docUrl": "", "role": ""
			}]}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := json.Marshal(tt.control)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want.json, string(got))
		})
	}
}

func TestControlPath(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		control Control
		want    string
	}{
		{name: "a control of a group", control: Control{Analyzer: "gitlab", Name: "ci.image"}, want: "gitlab.ci.image"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.control.Path())
		})
	}
}
