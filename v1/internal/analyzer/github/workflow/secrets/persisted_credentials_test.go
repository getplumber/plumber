package secrets

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

func TestPersistedCredentials(t *testing.T) {
	t.Parallel()
	ck := PersistedCredentials(configworkflow.PersistedCredentials{})
	assert.Equal(t, "persisted_credentials", ck.Name)
	assert.Equal(t, "github.workflow.secrets.persisted_credentials", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, credentialsInput{Checkouts: []checkout{}, Uploads: []upload{}}, got)
}

func TestCredentials(t *testing.T) {
	t.Parallel()
	step := func(line int, uses string, with map[string]string) model.Step {
		s := model.Step{Plumber: model.StepFacts{Line: line}, Uses: uses, With: map[string]model.Scalar{}}
		for name, value := range with {
			s.With[name] = model.Scalar{Value: value}
		}
		return s
	}
	type want struct {
		input credentialsInput
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the inputs of both actions",
			doc: &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{
				step(3, "Actions/Checkout@v4", map[string]string{"Persist-Credentials": " false ", "path": "./repo/"}),
				step(4, "actions/upload-artifact@v3", map[string]string{"path": "dist\n\n!x", "include-hidden-files": "true"}),
			}}}}}},
			want: want{input: credentialsInput{
				Checkouts: []checkout{{File: "ci.yml", Line: 3, Job: "a", Uses: "Actions/Checkout@v4", Ref: "v4", PersistCredentials: "false", Directory: "repo", Later: []int{0}}},
				Uploads: []upload{{File: "ci.yml", Line: 4, Uses: "actions/upload-artifact@v3", Ref: "v3", HiddenFiles: "true", Patterns: []pattern{
					{Text: "dist", Path: "dist"}, {Text: "!x", Path: "x", Exclude: true},
				}}},
			}},
		},
		{
			name: "their defaults",
			doc: &document.Document{Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: []model.Step{
				step(3, "actions/upload-artifact@v4", nil), step(4, "actions/checkout@v4", nil),
			}}}}}},
			want: want{input: credentialsInput{
				Checkouts: []checkout{{File: "ci.yml", Line: 4, Job: "a", Uses: "actions/checkout@v4", Ref: "v4", PersistCredentials: "true", Later: []int{}}},
				Uploads:   []upload{{File: "ci.yml", Line: 3, Uses: "actions/upload-artifact@v4", Ref: "v4", HiddenFiles: "false", Patterns: []pattern{}}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.input, credentials(tt.doc))
		})
	}
}
