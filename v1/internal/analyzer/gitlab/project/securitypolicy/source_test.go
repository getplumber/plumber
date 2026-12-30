package securitypolicy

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

func TestSource(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		cfg  configproject.SecurityPolicySource
		doc  *document.Document
		want want
	}{
		{
			name: "the linked project and the settings",
			cfg:  configproject.SecurityPolicySource{Enabled: true, ExpectedProjectID: new(42)},
			doc:  &document.Document{PolicyProject: model.PolicyProject{ID: 42, Path: "acme/policies"}},
			want: want{
				name: "source", policy: "gitlab.project.security_policy.source", needs: []check.Need{need.PolicyProject},
				input: securityPolicySourceInput{Project: model.PolicyProject{ID: 42, Path: "acme/policies"}, Config: configproject.SecurityPolicySource{Enabled: true, ExpectedProjectID: new(42)}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Source(tt.cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
