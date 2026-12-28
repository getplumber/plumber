package triggers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

func TestDangerousTriggers(t *testing.T) {
	t.Parallel()
	ck := DangerousTriggers(configworkflow.DangerousTriggers{})
	assert.Equal(t, "dangerous_triggers", ck.Name)
	assert.Equal(t, "github.workflow.triggers.dangerous_triggers", ck.Policy)
	assert.Equal(t, []check.Need{need.Workflows, need.Imports}, ck.Needs)
	got, err := ck.Input(&document.Document{})
	require.NoError(t, err)
	assert.Equal(t, dangerousTriggersInput{Checkouts: []checkout{}, Workflows: []upstreamTrigger{}}, got)
}

func TestUpstreams(t *testing.T) {
	t.Parallel()
	type want struct {
		upstreams []upstreamTrigger
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the own workflows only",
			doc: &document.Document{
				Workflows: []*model.Workflow{{Plumber: model.File{Path: "ci.yml"}, Name: "CI", On: model.On{"push": {}}}, {Plumber: model.File{Path: "x.yml"}}},
				Imports:   document.Imports{Workflows: []*model.Workflow{{Plumber: model.File{Path: "remote"}}}},
			},
			want: want{upstreams: []upstreamTrigger{{Name: "CI", Path: "ci.yml", Events: []string{"push"}}, {Path: "x.yml", Events: []string{}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.upstreams, upstreams(tt.doc))
		})
	}
}
