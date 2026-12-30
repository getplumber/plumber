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

func TestApprovalSettings(t *testing.T) {
	t.Parallel()
	cfg := configproject.ApprovalSettings{Enabled: true}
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
			doc:  &document.Document{ApprovalSettings: &model.ApprovalSettings{PreventApprovalByAuthor: true}},
			want: want{name: "approval_settings", policy: "gitlab.project.merge_request.approval_settings", needs: []check.Need{need.ApprovalSettings}, input: approvalSettingsInput{Settings: &model.ApprovalSettings{PreventApprovalByAuthor: true}, Config: cfg}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := ApprovalSettings(cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
