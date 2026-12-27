package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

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
		invalid   []string
		want      want
	}{
		{name: "no workflow"},
		{name: "no problem", workflows: []*model.Workflow{{Path: "a.yml"}}},
		{
			name: "each problem with the path of its workflow",
			workflows: []*model.Workflow{
				{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}, {Line: 5, Message: "y"}}},
				{Path: "b.yml"},
				{Path: "c.yml", Problems: []yamldoc.Problem{{Line: 1, Message: "z"}}},
			},
			want: want{problems: []string{"a.yml: line 2: x", "a.yml: line 5: y", "c.yml: line 1: z"}},
		},
		{
			name:    "problems of an action",
			imports: Imports{Actions: []*model.Action{{Path: "action.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}}},
			want:    want{problems: []string{"action.yml: line 2: x"}},
		},
		{
			name:      "invalid files after the problems",
			workflows: []*model.Workflow{{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}},
			invalid:   []string{"parse b.yml: yaml: line 1: bad"},
			want:      want{problems: []string{"a.yml: line 2: x", "parse b.yml: yaml: line 1: bad"}},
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
				Workflows: []*model.Workflow{{Path: "ci.yml"}},
				Imports: Imports{
					Workflows: []*model.Workflow{{Path: "w", Chain: []string{"ci.yml", "acme/ci/w.yml@v1"}}},
					Actions:   []*model.Action{{Path: "a", Chain: []string{"ci.yml", "acme/a@v1"}}},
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
