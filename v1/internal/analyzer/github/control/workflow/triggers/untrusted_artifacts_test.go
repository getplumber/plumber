package triggers

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestDownloads(t *testing.T) {
	t.Parallel()
	const steps = "\njobs:\n  a:\n    if: vars.X\n    steps:\n      - uses: actions/checkout@v6\n      - uses: actions/download-artifact@v8\n      - run: make\n"
	type want struct {
		lines []int
		next  []int
	}
	tests := []struct {
		name     string
		workflow string
		want     want
	}{
		{name: "a workflow that follows another", workflow: "on: {workflow_run: {workflows: [ci]}}" + steps, want: want{lines: []int{7}, next: []int{1}}},
		{name: "another event", workflow: "on: push" + steps},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse("deploy.yml", []byte(tt.workflow))
			require.NoError(t, err)
			var got want
			for _, d := range downloads(&document.Document{Workflows: []*model.Workflow{w}}) {
				got.lines, got.next = append(got.lines, d.Step.Line), append(got.next, len(d.Next))
				assert.Equal(t, "a", d.Job)
				assert.Len(t, d.Conditions, 1)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
