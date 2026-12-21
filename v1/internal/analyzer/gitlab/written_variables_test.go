package gitlab

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

func TestWrittenVariables(t *testing.T) {
	t.Parallel()
	ci := &model.Config{
		Variables: map[string]model.Variable{"ROOT": {Value: "r", File: ".gitlab-ci.yml", Line: 2}},
		Jobs: []model.Job{
			{Name: "build", Variables: map[string]model.Variable{"B": {Value: "b", File: "ci/a.yml", Line: 4}}},
			{Name: "test"},
		},
	}
	assert.Equal(t, []writtenVariable{
		{Name: "ROOT", Value: "r", File: ".gitlab-ci.yml", Line: 2},
		{Name: "B", Value: "b", Job: "build", File: "ci/a.yml", Line: 4},
	}, writtenVariables(ci))
}

func TestWritten(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		vars map[string]model.Variable
		want []writtenVariable
	}{
		{name: "none", want: []writtenVariable{}},
		{
			name: "sorted by name",
			vars: map[string]model.Variable{"B": {Value: "2"}, "A": {Value: "1"}},
			want: []writtenVariable{{Name: "A", Value: "1", Job: "build"}, {Name: "B", Value: "2", Job: "build"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, written(tt.vars, "build"))
		})
	}
}

func TestUpperAll(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{}, upperAll(nil))
	assert.Equal(t, []string{"CI_DEBUG_TRACE", "A"}, upperAll([]string{"ci_Debug_trace", "A"}))
}
