package document

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestWrittenVariables(t *testing.T) {
	t.Parallel()
	ci := &model.Config{
		Plumber:   model.ConfigFacts{ProjectFiles: []string{".gitlab-ci.yml"}},
		Variables: map[string]model.Variable{"ROOT": {Value: "r", Plumber: model.VariableFacts{File: ".gitlab-ci.yml", Line: 2}}},
		Jobs: []model.Job{
			{Name: "build", Variables: map[string]model.Variable{"b": {Value: "b", Plumber: model.VariableFacts{File: "ci/a.yml", Line: 4}}}},
			{Name: "test"},
		},
	}
	assert.Equal(t, []WrittenVariable{
		{Name: "ROOT", Key: "ROOT", Value: "r", File: ".gitlab-ci.yml", Line: 2, Own: true},
		{Name: "b", Key: "B", Value: "b", Job: "build", File: "ci/a.yml", Line: 4},
	}, WrittenVariables(ci))
}

func TestWrittenVariablesIn(t *testing.T) {
	t.Parallel()
	ci := &model.Config{Plumber: model.ConfigFacts{ProjectFiles: []string{"ci/own.yml"}}}
	tests := []struct {
		name string
		vars map[string]model.Variable
		want []WrittenVariable
	}{
		{name: "none", want: []WrittenVariable{}},
		{
			name: "sorted by name, keyed in upper case, own when a project file is where the variable was found",
			vars: map[string]model.Variable{"b": {Value: "2", Plumber: model.VariableFacts{File: "t.yml"}}, "A": {Value: "1", Plumber: model.VariableFacts{File: "ci/own.yml"}}, "C": {Value: "3", Plumber: model.VariableFacts{File: "ci/own.yml", Unlocated: true}}},
			want: []WrittenVariable{
				{Name: "A", Key: "A", Value: "1", Job: "build", File: "ci/own.yml", Own: true},
				{Name: "C", Key: "C", Value: "3", Job: "build", File: "ci/own.yml"},
				{Name: "b", Key: "B", Value: "2", Job: "build", File: "t.yml"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, WrittenVariablesIn(ci, tt.vars, "build"))
		})
	}
}
