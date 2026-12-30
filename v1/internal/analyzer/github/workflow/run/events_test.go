package run

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestFileEvents(t *testing.T) {
	t.Parallel()
	const dir = ".github/workflows/"
	call := func(uses string) []model.Job { return []model.Job{{Uses: uses}} }
	type want struct {
		events map[string][]string
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{name: "none", doc: &document.Document{}, want: want{events: map[string][]string{}}},
		{
			name: "own workflows keep their events, and an import has those of its callers",
			doc: &document.Document{
				Workflows: []*model.Workflow{
					{Plumber: model.File{Path: dir + "a.yml"}, On: model.On{"push": {}, "issues": {}}, Jobs: call("acme/ci/" + dir + "r.yml@v1")},
					{Plumber: model.File{Path: dir + "b.yml"}, On: model.On{"push": {}, "fork": {}, "workflow_call": {}}, Jobs: call("acme/ci/" + dir + "r.yml@v1")},
					{Plumber: model.File{Path: dir + "c.yml"}, On: model.On{"workflow_call": {}}},
				},
				Imports: document.Imports{Workflows: []*model.Workflow{{
					Plumber: model.File{Path: "r", Reference: model.Reference{Owner: "acme", Repo: "ci", Path: dir + "r.yml", Ref: "v1"}}, On: model.On{"workflow_call": {}},
				}}},
			},
			want: want{events: map[string][]string{
				dir + "a.yml": {"issues", "push"}, dir + "b.yml": {"fork", "push", "workflow_call"}, dir + "c.yml": {"workflow_call"}, "r": {"fork", "issues", "push", "workflow_call"},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.events, fileEvents(tt.doc))
		})
	}
}
