package document

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/report"
)

func usesSteps(uses ...string) []model.Step {
	var out []model.Step
	for _, u := range uses {
		out = append(out, model.Step{Uses: u})
	}
	return out
}

func TestDocumentCallers(t *testing.T) {
	t.Parallel()
	const ci = ".github/workflows/ci.yml"
	action := func(ref model.Reference, uses ...string) *model.Action {
		return &model.Action{Plumber: model.File{Path: ref.String() + "/action.yml", Reference: ref}, Runs: model.Runs{Steps: usesSteps(uses...)}}
	}
	remote := func(dir string) model.Reference {
		return model.Reference{Owner: "acme", Repo: "ci", Path: dir, Ref: "v1"}
	}
	var wide []*model.Action
	var all []string
	for i := range maxCallers + 1 {
		wide = append(wide, action(model.Reference{Path: fmt.Sprintf("a%d", i)}))
		all = append(all, fmt.Sprintf("./a%d", i))
	}
	start := Caller{Workflow: ci, Own: true, Via: []string{}}
	type want struct {
		callers  map[string][]Caller
		count    int
		degraded []report.Degradation
	}
	tests := []struct {
		name     string
		lockfile *model.Lockfile
		uses     []string
		actions  []*model.Action
		want     want
	}{
		{name: "no lockfile", uses: []string{"./a"}, actions: []*model.Action{action(model.Reference{Path: "a"})}, want: want{callers: map[string][]Caller{}}},
		{
			name: "own actions have no anchor, and what a remote one uses keeps its own", lockfile: &model.Lockfile{},
			uses: []string{"./a", "docker://alpine", "acme/unread@v1"},
			actions: []*model.Action{
				action(model.Reference{Path: "a"}, "Acme/CI/outer@v1"),
				action(remote("outer"), "$/inner"),
				action(remote("inner")),
			},
			want: want{count: 4, callers: map[string][]Caller{
				ci:                            {start},
				"./a/action.yml":              {{Workflow: ci, Own: true, Via: []string{"./a"}}},
				"acme/ci/outer@v1/action.yml": {{Workflow: ci, Own: true, Via: []string{"./a", "Acme/CI/outer@v1"}, Anchor: "acme/ci@v1"}},
				"acme/ci/inner@v1/action.yml": {{Workflow: ci, Own: true, Via: []string{"./a", "Acme/CI/outer@v1", "$/inner"}, Anchor: "acme/ci@v1"}},
			}},
		},
		{
			name: "actions that use each other", lockfile: &model.Lockfile{},
			uses:    []string{"./a", "./a"},
			actions: []*model.Action{action(model.Reference{Path: "a"}, "./b"), action(model.Reference{Path: "b"}, "./a")},
			want: want{count: 3, callers: map[string][]Caller{
				ci:               {start},
				"./a/action.yml": {{Workflow: ci, Own: true, Via: []string{"./a"}}},
				"./b/action.yml": {{Workflow: ci, Own: true, Via: []string{"./a", "./b"}}},
			}},
		},
		{
			name: "too many", lockfile: &model.Lockfile{}, uses: all, actions: wide,
			want: want{count: maxCallers + 1, degraded: []report.Degradation{{
				Subject: "the workflows that reach each action", Reason: "there are too many of them",
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc := &Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: ci}, Jobs: []model.Job{{Steps: usesSteps(tt.uses...)}}}},
				Imports:   Imports{Actions: tt.actions}, Lockfile: tt.lockfile, Degraded: &analyzer.Degraded{},
			}
			got := doc.Callers()
			assert.Len(t, got, tt.want.count)
			if tt.want.callers != nil {
				assert.Equal(t, tt.want.callers, got)
			}
			assert.Equal(t, tt.want.degraded, doc.Degraded.List())
		})
	}
}
