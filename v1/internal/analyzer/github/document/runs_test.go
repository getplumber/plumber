package document

import (
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestRunEvents(t *testing.T) {
	t.Parallel()
	type want struct {
		events []string
	}
	tests := []struct {
		name string
		run  Run
		want want
	}{
		{name: "without workflow_call", run: Run{Workflow: &model.Workflow{On: model.On{"push": {}, "workflow_call": {}}}}, want: want{events: []string{"push"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.events, tt.run.Events())
		})
	}
}

func TestDocumentRuns(t *testing.T) {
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
	type run struct {
		workflow   string
		conditions []string
	}
	type want struct {
		runs map[string][]run
	}
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{name: "a workflow that only others call, and nobody does", doc: &Document{Workflows: []*model.Workflow{called}}, want: want{runs: map[string][]run{}}},
		{
			name: "a workflow called by two others, once per condition",
			doc: &Document{Workflows: []*model.Workflow{
				with(top, call("x", "./"+dir+"called.yml"), call("x", "./"+dir+"called.yml"), call("y", "./"+dir+"called.yml"), call("", "./"+dir+"called.yml")),
				with(other, call("", "./"+dir+"called.yml")), called,
			}},
			want: want{runs: map[string][]run{
				top.Plumber.Path:    {{top.Plumber.Path, []string{}}},
				other.Plumber.Path:  {{other.Plumber.Path, []string{}}},
				called.Plumber.Path: {{top.Plumber.Path, []string{"x"}}, {top.Plumber.Path, []string{"y"}}, {top.Plumber.Path, []string{}}, {other.Plumber.Path, []string{}}},
			}},
		},
		{
			name: "workflows that call each other",
			doc:  &Document{Workflows: []*model.Workflow{with(top, call("", "./"+dir+"called.yml")), with(called, call("", "./"+dir+"called.yml"))}},
			want: want{runs: map[string][]run{top.Plumber.Path: {{top.Plumber.Path, []string{}}}, called.Plumber.Path: {{top.Plumber.Path, []string{}}}}},
		},
		{
			name: "the actions of an imported workflow",
			doc: &Document{
				Workflows: []*model.Workflow{with(top, call("x", "Acme/ci/"+dir+"r.yml@v1"))},
				Imports:   Imports{Workflows: []*model.Workflow{with(remote, uses("step", "acme/b@v1"))}, Actions: []*model.Action{remoteAction}},
			},
			want: want{runs: map[string][]run{top.Plumber.Path: {{top.Plumber.Path, []string{}}}, "remote": {{top.Plumber.Path, []string{"x"}}}, "b": {{top.Plumber.Path, []string{"x", "job", "step"}}}}},
		},
		{
			name: "an own workflow called by the name of the repository",
			doc: &Document{
				Workflows: []*model.Workflow{with(top, call("", "me/repo/"+dir+"called.yml@main")), called},
				Imports:   Imports{Own: map[string]*model.Workflow{"me/repo/" + dir + "called.yml@main": called}},
			},
			want: want{runs: map[string][]run{top.Plumber.Path: {{top.Plumber.Path, []string{}}}, called.Plumber.Path: {{top.Plumber.Path, []string{}}}}},
		},
		{
			name: "an action and the ones it uses, under the job and the step",
			doc:  &Document{Workflows: []*model.Workflow{with(top, uses("step", "./a", "acme/unread@v1", ""))}, Imports: Imports{Actions: []*model.Action{ownAction, remoteAction}}},
			want: want{runs: map[string][]run{
				top.Plumber.Path: {{top.Plumber.Path, []string{}}}, "a/action.yml": {{top.Plumber.Path, []string{"job", "step"}}}, "b": {{top.Plumber.Path, []string{"job", "step"}}},
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := map[string][]run{}
			for file, runs := range tt.doc.Runs() {
				for _, r := range runs {
					got[file] = append(got[file], run{r.Workflow.Plumber.Path, r.Conditions})
				}
			}
			assert.Equal(t, tt.want.runs, got)
		})
	}
}

func TestDocumentRunsBounded(t *testing.T) {
	t.Parallel()
	var actions []*model.Action
	for i := range 40 {
		var steps []model.Step
		for j := range 5 {
			steps = append(steps, model.Step{Uses: fmt.Sprintf("./a%d", i+1), If: fmt.Sprintf("%d-%d", i, j)})
		}
		actions = append(actions, &model.Action{
			Plumber: model.File{Path: strconv.Itoa(i), Reference: model.Reference{Path: fmt.Sprintf("a%d", i)}}, Runs: model.Runs{Steps: steps},
		})
	}
	type want struct {
		runs int
		last []string
	}
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{
			name: "more conditions than are kept end in a run under none",
			doc: &Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, On: model.On{"push": {}}, Jobs: []model.Job{{Steps: []model.Step{{Uses: "./a0"}}}}}},
				Imports:   Imports{Actions: actions},
			},
			want: want{runs: maxGuardedRuns + 1, last: []string{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runs := tt.doc.Runs()["3"]
			assert.Len(t, runs, tt.want.runs)
			assert.Equal(t, tt.want.last, runs[len(runs)-1].Conditions)
		})
	}
}
