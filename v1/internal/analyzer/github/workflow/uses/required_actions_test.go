package uses

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

func TestRequiredActions(t *testing.T) {
	t.Parallel()
	ck := RequiredActions(configworkflow.RequiredActions{Required: setting.Required{Required: "Acme/CI AND acme/lint@v1"}})
	assert.Equal(t, "required_actions", ck.Name)
	assert.Equal(t, "github.workflow.uses.required_actions", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{Imports: document.Imports{Unread: 2}, Unread: []document.InvalidFile{{Path: "a.yml"}}})
	require.NoError(t, err)
	assert.Equal(t, requiredInput{
		Uses:            []string{},
		Unread:          2,
		UnreadWorkflows: 1,
		Folded:          map[string]string{"Acme/CI": "acme/ci", "acme/lint@v1": "acme/lint@v1"},
		Config:          requiredSettings{RequiredGroups: [][]string{{"Acme/CI", "acme/lint@v1"}}},
	}, got)
}

func TestUsedNames(t *testing.T) {
	t.Parallel()
	type want struct {
		names []string
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "jobs and steps of the workflows and of what they import, once each, with no ref",
			doc: &document.Document{
				Workflows: []*model.Workflow{{Jobs: []model.Job{
					{Uses: "Acme/CI/.github/workflows/A.yml@v1"},
					{Steps: []model.Step{{Uses: "actions/checkout@v6"}, {}, {Uses: "actions/checkout@v5"}, {Uses: "./ci/Outer"}}},
				}}},
				Imports: document.Imports{
					Workflows: []*model.Workflow{{
						Plumber: model.File{Reference: model.Reference{Owner: "Acme", Repo: "CI", Path: ".github/workflows/b.yml", Ref: "v1"}},
						Jobs:    []model.Job{{Steps: []model.Step{{Uses: "acme/lint@v1"}}}},
					}},
					Actions: []*model.Action{{Plumber: model.File{Reference: model.Reference{Path: "ci/Outer"}}, Runs: model.Runs{Steps: []model.Step{{Uses: "acme/scan@v1"}}}}},
				},
			},
			want: want{names: []string{
				"./ci/Outer", "acme/ci/.github/workflows/A.yml", "acme/ci/.github/workflows/b.yml", "acme/lint", "acme/scan", "actions/checkout",
			}},
		},
		{name: "nothing is an empty list, not null", doc: &document.Document{}, want: want{names: []string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.names, usedNames(tt.doc))
		})
	}
}
