package permissions

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestPermissionsOf(t *testing.T) {
	t.Parallel()
	type want struct {
		permissions []*model.Permissions
	}
	own, all := &model.Permissions{Value: map[string]string{}, Line: 5}, &model.Permissions{Value: "write-all", Line: 2}
	tests := []struct {
		name     string
		workflow *model.Workflow
		want     want
	}{
		{
			name:     "the job's block, else the workflow's",
			workflow: &model.Workflow{Permissions: all, Jobs: []model.Job{{ID: "a", Permissions: own}, {ID: "b"}}},
			want:     want{permissions: []*model.Permissions{{Value: map[string]string{}, Line: 5}, {Value: "write-all", Line: 2}}},
		},
		{name: "none", workflow: &model.Workflow{Jobs: []model.Job{{ID: "a"}}}, want: want{permissions: []*model.Permissions{nil}}},
		{name: "no job", workflow: &model.Workflow{Permissions: all}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := permissionsOf(&document.Document{
				Workflows: []*model.Workflow{tt.workflow},
				Imports:   document.Imports{Workflows: []*model.Workflow{{Jobs: []model.Job{{ID: "imported"}}}}},
			})
			assert.NotNil(t, in.Jobs)
			var got []*model.Permissions
			for _, job := range in.Jobs {
				got = append(got, job.Permissions)
			}
			assert.Equal(t, tt.want.permissions, got)
		})
	}
}
