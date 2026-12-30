package finding

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
)

func TestSortPaths(t *testing.T) {
	t.Parallel()
	at := func(grade config.Grade, file string, line int) Path {
		return Path{Grade: grade, Steps: []Step{{Kind: "entry", File: file, Line: line}}}
	}
	type want struct {
		paths []Path
	}
	tests := []struct {
		name  string
		paths []Path
		want  want
	}{
		{name: "the worst grade first", paths: []Path{at("D", "a", 1), at("E", "b", 1)}, want: want{paths: []Path{at("E", "b", 1), at("D", "a", 1)}}},
		{name: "then by file and line", paths: []Path{at("E", "b", 1), at("E", "a", 2), at("E", "a", 1)}, want: want{paths: []Path{at("E", "a", 1), at("E", "a", 2), at("E", "b", 1)}}},
		{name: "then by title", paths: []Path{{Title: "b"}, {Title: "a"}}, want: want{paths: []Path{{Title: "a"}, {Title: "b"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := slices.Clone(tt.paths)
			SortPaths(got)
			assert.Equal(t, tt.want.paths, got)
		})
	}
}

func TestPathGoals(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		steps []Step
		want  int
	}{
		{name: "none", steps: []Step{{Kind: "entry"}}},
		{name: "two", steps: []Step{{Kind: "entry"}, {Kind: "goal", Text: "a"}, {Kind: "goal", Text: "b"}}, want: 2},
		{name: "the same secret in two jobs", steps: []Step{{Kind: "goal", Text: "a", Line: 1}, {Kind: "goal", Text: "a", Line: 2}}, want: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Path{Steps: tt.steps}.Goals())
		})
	}
}
