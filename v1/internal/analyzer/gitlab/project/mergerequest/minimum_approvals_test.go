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

func TestMinimumApprovals(t *testing.T) {
	t.Parallel()
	cfg := configproject.MinimumApprovals{Enabled: true}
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
			doc:  &document.Document{ApprovalRules: []model.ApprovalRule{{Name: "a", ApprovalsRequired: 1}}},
			want: want{name: "minimum_approvals", policy: "gitlab.project.merge_request.minimum_approvals", needs: []check.Need{need.ApprovalRules}, input: minimumApprovalsInput{Rules: []model.ApprovalRule{{Name: "a", ApprovalsRequired: 1}}, Config: cfg}},
		},
		{name: "no rule: an empty list, not null", doc: &document.Document{}, want: want{name: "minimum_approvals", policy: "gitlab.project.merge_request.minimum_approvals", needs: []check.Need{need.ApprovalRules}, input: minimumApprovalsInput{Rules: []model.ApprovalRule{}, Config: cfg}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := MinimumApprovals(cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
