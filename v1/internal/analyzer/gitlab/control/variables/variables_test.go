package variables

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestVariablesOf(t *testing.T) {
	t.Parallel()
	type want struct {
		input variablesInput
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the project's variables",
			doc:  &document.Document{Variables: []model.SettingsVariable{{Name: "TOKEN", Type: "env_var", Environment: "*"}}},
			want: want{input: variablesInput{Variables: []model.SettingsVariable{{Name: "TOKEN", Type: "env_var", Environment: "*"}}}},
		},
		{name: "none", doc: &document.Document{}, want: want{input: variablesInput{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: variablesOf(tt.doc)})
		})
	}
}
