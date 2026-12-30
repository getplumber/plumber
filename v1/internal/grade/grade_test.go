package grade

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGradeRange(t *testing.T) {
	t.Parallel()
	type want struct {
		lowest, highest int
		ok              bool
	}
	tests := []struct {
		name  string
		grade Grade
		want  want
	}{
		{name: "a grade", grade: B, want: want{lowest: 71, highest: 89, ok: true}},
		{name: "in lower case", grade: "c", want: want{lowest: 51, highest: 70, ok: true}},
		{name: "not a grade", grade: "F"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			lowest, highest, ok := tt.grade.Range()
			assert.Equal(t, tt.want, want{lowest: lowest, highest: highest, ok: ok})
		})
	}
}

func TestGradeMeaning(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, g := range []Grade{A, B, C, D, E} {
		text := g.Meaning()
		assert.NotEmpty(t, text)
		assert.False(t, seen[text], g)
		seen[text] = true
	}
}
