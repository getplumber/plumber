package document

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func TestDocumentProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		imports   Imports
		invalid   []InvalidFile
		want      want
	}{
		{name: "no workflow"},
		{name: "no problem", workflows: []*model.Workflow{{Plumber: model.File{Path: "a.yml"}}}},
		{
			name: "each problem with the path of its workflow",
			workflows: []*model.Workflow{
				{Plumber: model.File{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}, {Line: 5, Message: "y"}}}},
				{Plumber: model.File{Path: "b.yml"}},
				{Plumber: model.File{Path: "c.yml", Problems: []yamldoc.Problem{{Line: 1, Message: "z"}}}},
			},
			want: want{problems: []string{"a.yml: line 2: x", "a.yml: line 5: y", "c.yml: line 1: z"}},
		},
		{
			name:    "problems of an action",
			imports: Imports{Actions: []*model.Action{{Plumber: model.File{Path: "action.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}}}},
			want:    want{problems: []string{"action.yml: line 2: x"}},
		},
		{
			name:      "invalid files after the problems",
			workflows: []*model.Workflow{{Plumber: model.File{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}}},
			invalid:   []InvalidFile{{Path: "b.yml", Err: errors.New("yaml: line 1: bad")}},
			imports:   Imports{Invalid: []InvalidFile{{Path: "a/action.yml", Err: errors.New("bad")}}},
			want:      want{problems: []string{"a.yml: line 2: x", "parse b.yml: yaml: line 1: bad", "parse a/action.yml: bad"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{Workflows: tt.workflows, Imports: tt.imports, Invalid: tt.invalid}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestDocumentAdmit(t *testing.T) {
	t.Parallel()
	d := &Document{}
	most := model.File{Copied: yamldoc.Copies{Values: 200000}}
	require.NoError(t, d.Admit(most))
	require.NoError(t, d.Admit(model.File{}))
	require.ErrorIs(t, d.Admit(model.File{Copied: yamldoc.Copies{Values: 1}}), yamldoc.ErrTooManyCopies)
	require.NoError(t, d.Admit(model.File{}), "a refused file doesn't count")
}

func TestDocumentChains(t *testing.T) {
	t.Parallel()
	type want struct {
		chains map[string][]string
	}
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{
			name: "imports only",
			doc: &Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}}},
				Imports: Imports{
					Workflows: []*model.Workflow{{Plumber: model.File{Path: "w", Chain: []string{"ci.yml", "acme/ci/w.yml@v1"}}}},
					Actions:   []*model.Action{{Plumber: model.File{Path: "a", Chain: []string{"ci.yml", "acme/a@v1"}}}},
				},
			},
			want: want{chains: map[string][]string{"w": {"ci.yml", "acme/ci/w.yml@v1"}, "a": {"ci.yml", "acme/a@v1"}}},
		},
		{name: "no import", doc: &Document{}, want: want{chains: map[string][]string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.chains, tt.doc.Chains())
		})
	}
}

func TestInvalidFileString(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		file InvalidFile
		want want
	}{
		{name: "path and error", file: InvalidFile{Path: "ci.yml", Err: errors.New("boom")}, want: want{text: "parse ci.yml: boom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.file.String())
		})
	}
}

func TestDocumentAllWorkflows(t *testing.T) {
	t.Parallel()
	own, imported := &model.Workflow{Plumber: model.File{Path: "ci.yml"}}, &model.Workflow{Plumber: model.File{Path: "w"}}
	type want struct {
		workflows []*model.Workflow
	}
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{
			name: "own, then imported",
			doc:  &Document{Workflows: []*model.Workflow{own}, Imports: Imports{Workflows: []*model.Workflow{imported}}},
			want: want{workflows: []*model.Workflow{own, imported}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.workflows, tt.doc.AllWorkflows())
		})
	}
}

func TestDocumentAllSteps(t *testing.T) {
	t.Parallel()
	type want struct {
		steps []string
	}
	one := func(line int) []model.Step { return []model.Step{{Plumber: model.StepFacts{Line: line}}} }
	tests := []struct {
		name string
		doc  *Document
		want want
	}{
		{
			name: "of the workflows, then of the imported workflows and actions",
			doc: &Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Jobs: []model.Job{{ID: "a", Steps: one(1)}, {ID: "b", Steps: []model.Step{{Plumber: model.StepFacts{Line: 2}, Uses: "./a"}}}}}},
				Imports: Imports{
					Workflows: []*model.Workflow{{Plumber: model.File{Path: "w"}, Jobs: []model.Job{{ID: "c", Steps: one(3)}}}},
					Actions:   []*model.Action{{Plumber: model.File{Path: "action.yml", Reference: model.Reference{Path: "a"}}, Runs: model.Runs{Steps: one(4)}}},
				},
			},
			want: want{steps: []string{"ci.yml a 1", "ci.yml b 2", "w c 3", "action.yml  4"}},
		},
		{name: "none", doc: &Document{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, s := range tt.doc.AllSteps() {
				got = append(got, fmt.Sprintf("%s %s %d", s.Workflow.Plumber.Path, s.Job.ID, s.Plumber.Line))
			}
			assert.Equal(t, tt.want.steps, got)
		})
	}
}

func TestDocumentRepositoryPath(t *testing.T) {
	t.Parallel()
	type want struct {
		repository string
	}
	tests := []struct {
		name  string
		given string
		want  want
	}{
		{name: "without its host, in lower case", given: "github.com/O/R", want: want{repository: "o/r"}},
		{name: "a clone with no origin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.repository, (&Document{Repository: tt.given}).RepositoryPath())
		})
	}
}
