package plan

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStatusesOf(t *testing.T) {
	t.Parallel()
	all := statuses{"gitlab.ci.image": runs, "gitlab.ci.cache": turnedOff, "gitlab.project.members": needsProvider}
	tests := []struct {
		name    string
		control string
		want    []status
	}{
		{name: "a control", control: "gitlab.ci.image", want: []status{runs}},
		{name: "a group", control: "gitlab.ci", want: []status{turnedOff, runs}},
		{name: "a control with no status", control: "github.workflow.run"},
		{name: "the start of a name", control: "gitlab"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := all.of(tt.control)
			slices.Sort(got)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestStatusesFilter(t *testing.T) {
	t.Parallel()
	all := statuses{"gitlab.ci.image": runs, "gitlab.ci.cache": turnedOff}
	tests := []struct {
		name  string
		names []string
		keep  func([]status) bool
		want  []string
	}{
		{name: "the names with no status, in order", names: []string{"b", "gitlab.ci", "a"}, keep: func(got []status) bool { return len(got) == 0 }, want: []string{"b", "a"}},
		{name: "none", keep: func([]status) bool { return true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			names := slices.Clone(tt.names)
			assert.Equal(t, tt.want, all.filter(tt.names, tt.keep))
			assert.Equal(t, names, tt.names, "the names given stay as they are")
		})
	}
}
