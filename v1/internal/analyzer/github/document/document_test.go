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
			name:      "invalid files after the problems",
			workflows: []*model.Workflow{{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}},
			invalid:   []string{"parse b.yml: yaml: line 1: bad"},
			want:      want{problems: []string{"a.yml: line 2: x", "parse b.yml: yaml: line 1: bad"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Document{Workflows: tt.workflows, Invalid: tt.invalid}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}
