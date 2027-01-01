package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestDocumentStartedBy(t *testing.T) {
	t.Parallel()
	const dir = ".github/workflows/"
	uses := func(ifs string, all ...string) model.Job {
		job := model.Job{If: "job"}
		for _, u := range all {
			job.Steps = append(job.Steps, model.Step{Uses: u, If: ifs})
		}
		return job
	}
	call := func(ifs, u string) model.Job { return model.Job{If: ifs, Uses: u} }
	top := &model.Workflow{Plumber: model.File{Path: dir + "top.yml"}, On: model.On{"push": {}}}
	other := &model.Workflow{Plumber: model.File{Path: dir + "other.yml"}, On: model.On{"fork": {}}}
	called := &model.Workflow{Plumber: model.File{Path: dir + "called.yml"}, On: model.On{"workflow_call": {}}}
	remote := &model.Workflow{Plumber: model.File{Path: "remote", Reference: model.Reference{Owner: "acme", Repo: "ci", Path: dir + "r.yml", Ref: "v1"}}}
	with := func(w *model.Workflow, jobs ...model.Job) *model.Workflow {
		c := *w
		c.Jobs = jobs
		return &c
	}
	ownAction := &model.Action{Plumber: model.File{Path: "a/action.yml", Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Steps: []model.Step{{Uses: "acme/b@v1"}, {Uses: "./a"}}}}
	remoteAction := &model.Action{Plumber: model.File{Path: "b", Reference: model.Reference{Owner: "acme", Repo: "b", Ref: "v1"}}}
	type want struct {
		starts map[string][]string
	}
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{name: "a workflow that only others call, and nobody does", doc: &Document{Workflows: []*model.Workflow{called}}, want: want{starts: map[string][]string{}}},
		{
			name: "a workflow called by two others, once each",
			doc: &Document{Workflows: []*model.Workflow{
				with(top, call("x", "./"+dir+"called.yml"), call("x", "./"+dir+"called.yml"), call("y", "./"+dir+"called.yml"), call("", "./"+dir+"called.yml")),
				with(other, call("", "./"+dir+"called.yml")), called,
			}},
			want: want{starts: map[string][]string{
				top.Plumber.Path:    {top.Plumber.Path},
				other.Plumber.Path:  {other.Plumber.Path},
				called.Plumber.Path: {top.Plumber.Path, other.Plumber.Path},
			}},
		},
		{
			name: "workflows that call each other",
			doc:  &Document{Workflows: []*model.Workflow{with(top, call("", "./"+dir+"called.yml")), with(called, call("", "./"+dir+"called.yml"))}},
			want: want{starts: map[string][]string{top.Plumber.Path: {top.Plumber.Path}, called.Plumber.Path: {top.Plumber.Path}}},
		},
		{
			name: "the actions of an imported workflow",
			doc: &Document{
				Workflows: []*model.Workflow{with(top, call("x", "Acme/ci/"+dir+"r.yml@v1"))},
				Imports:   Imports{Workflows: []*model.Workflow{with(remote, uses("step", "acme/b@v1"))}, Actions: []*model.Action{remoteAction}},
			},
			want: want{starts: map[string][]string{top.Plumber.Path: {top.Plumber.Path}, "remote": {top.Plumber.Path}, "b": {top.Plumber.Path}}},
		},
		{
			name: "an own workflow called by the name of the repository",
			doc: &Document{
				Workflows: []*model.Workflow{with(top, call("", "me/repo/"+dir+"called.yml@main")), called},
				Imports:   Imports{Own: map[string]*model.Workflow{"me/repo/" + dir + "called.yml@main": called}},
			},
			want: want{starts: map[string][]string{top.Plumber.Path: {top.Plumber.Path}, called.Plumber.Path: {top.Plumber.Path}}},
		},
		{
			name: "an action and the ones it uses",
			doc:  &Document{Workflows: []*model.Workflow{with(top, uses("step", "./a", "acme/unread@v1", ""))}, Imports: Imports{Actions: []*model.Action{ownAction, remoteAction}}},
			want: want{starts: map[string][]string{
				top.Plumber.Path: {top.Plumber.Path}, "a/action.yml": {top.Plumber.Path}, "b": {top.Plumber.Path},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := map[string][]string{}
			for file, starts := range tt.doc.StartedBy() {
				for _, w := range starts {
					got[file] = append(got[file], w.Plumber.Path)
				}
			}
			assert.Equal(t, tt.want.starts, got)
		})
	}
}
