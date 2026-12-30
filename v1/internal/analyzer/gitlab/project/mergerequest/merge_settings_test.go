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

func TestMergeSettings(t *testing.T) {
	t.Parallel()
	cfg := configproject.MergeSettings{Enabled: true}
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
			doc:  &document.Document{MergeSettings: &model.MergeSettings{MergeMethod: "ff"}},
			want: want{name: "merge_settings", policy: "gitlab.project.merge_request.merge_settings", needs: []check.Need{need.MergeSettings}, input: mergeSettingsInput{Settings: &model.MergeSettings{MergeMethod: "ff"}, Config: cfg}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := MergeSettings(cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
