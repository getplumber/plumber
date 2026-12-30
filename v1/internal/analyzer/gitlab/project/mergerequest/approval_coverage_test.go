package mergerequest

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func TestApprovalCoverage(t *testing.T) {
	t.Parallel()
	cfg := configproject.ApprovalCoverage{Enabled: true}
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "what was read, with the settings",
			doc:  &document.Document{ApprovalRules: []model.ApprovalRule{{Name: "a", CoversProtectedBranches: true}}},
			want: want{name: "approval_coverage", policy: "gitlab.project.merge_request.approval_coverage", needs: []check.Need{need.ApprovalRules}, input: approvalCoverageInput{Rules: []model.ApprovalRule{{Name: "a", CoversProtectedBranches: true}}}},
		},
		{name: "no rule: an empty list, not null", doc: &document.Document{}, want: want{name: "approval_coverage", policy: "gitlab.project.merge_request.approval_coverage", needs: []check.Need{need.ApprovalRules}, input: approvalCoverageInput{Rules: []model.ApprovalRule{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := ApprovalCoverage(cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
