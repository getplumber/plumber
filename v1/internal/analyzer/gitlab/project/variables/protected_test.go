package variables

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

func TestProtected(t *testing.T) {
	t.Parallel()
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
			name: "the project's variables, from the variable list",
			doc:  &document.Document{Variables: []model.SettingsVariable{{Name: "TOKEN", Protected: true}}},
			want: want{
				name: "protected", policy: "gitlab.project.variables.protected", needs: []check.Need{need.SettingsVariables, check.Optional(need.Pipeline)},
				input: variablesInput{Variables: []model.SettingsVariable{{Name: "TOKEN", Protected: true}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Protected(configproject.ProtectedVariables{})
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
