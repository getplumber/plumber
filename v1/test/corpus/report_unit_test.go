//go:build cli && corpus

package corpus

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDiffKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		diffs []difference
	}
	tests := []struct {
		name      string
		ref, cand map[string]int
		want      want
	}{
		{name: "the same counts", ref: map[string]int{"exit": 0, "a": 2}, cand: map[string]int{"exit": 0, "a": 2}},
		{
			name: "missing on one side, or another count",
			ref:  map[string]int{"c": 1, "a": 1},
			cand: map[string]int{"c": 2, "b": 1},
			want: want{diffs: []difference{{key: "a", reference: 1}, {key: "b", candidate: 1}, {key: "c", reference: 1, candidate: 2}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.diffs, diffKeys(tt.ref, tt.cand))
		})
	}
}
