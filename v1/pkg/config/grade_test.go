package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGradeOf(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		points int
		want   Grade
	}{
		{name: "all the points", points: 100, want: GradeA},
		{name: "the lowest A", points: 90, want: GradeA},
		{name: "the highest B", points: 89, want: GradeB},
		{name: "the lowest C", points: 51, want: GradeC},
		{name: "the highest D", points: 50, want: GradeD},
		{name: "the highest E", points: 30, want: GradeE},
		{name: "no point", points: 0, want: GradeE},
		{name: "below zero", points: -1, want: GradeE},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, GradeOf(tt.points))
		})
	}
}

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
		{name: "a grade", grade: GradeB, want: want{lowest: 71, highest: 89, ok: true}},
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
