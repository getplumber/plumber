package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseStepsBeside(t *testing.T) {
	t.Parallel()
	type want struct {
		beside   map[string]int
		canceled []string
		problems []string
	}
	tests := []struct {
		name  string
		steps string
		want  want
	}{
		{name: "one after the other", steps: "[{id: a}, {id: b}]", want: want{beside: map[string]int{"a": 0, "b": 0}}},
		{name: "a group", steps: "[{id: a}, {parallel: [{id: b}, {id: c}, {id: d}]}, {id: e}]", want: want{beside: map[string]int{"a": 0, "b": 2, "c": 1, "d": 0, "e": 0}}},
		{name: "a group in a group", steps: "[{parallel: [{parallel: [{id: a}]}, {id: b}]}, {id: c}]", want: want{beside: map[string]int{"a": 1, "b": 0, "c": 0}}},
		{name: "in the background until the end", steps: "[{id: a, background: True}, {id: b}, {id: c}]", want: want{beside: map[string]int{"a": 2, "b": 0, "c": 0}}},
		{name: "until a wait", steps: "[{id: a, background: true}, {id: b}, {id: w, wait: A}, {id: c}]", want: want{beside: map[string]int{"a": 1, "b": 0, "w": 0, "c": 0}}},
		{name: "a wait for another", steps: "[{id: a, background: true}, {id: b, background: true}, {id: w, wait: [b]}]", want: want{beside: map[string]int{"a": 2, "b": 0, "w": 0}}},
		{name: "until everything is waited for", steps: "[{id: a, background: true}, {id: b}, {id: w, wait-all: }, {id: c}]", want: want{beside: map[string]int{"a": 1, "b": 0, "w": 0, "c": 0}}},
		{name: "a wait for everything that is off", steps: "[{id: a, background: true}, {id: w, wait-all: False}]", want: want{beside: map[string]int{"a": 1, "w": 0}}},
		{name: "until it is canceled", steps: "[{id: a, background: true}, {id: b}, {id: w, cancel: a}, {id: c}]", want: want{beside: map[string]int{"a": 1, "b": 0, "w": 0, "c": 0}, canceled: []string{"a"}}},
		{name: "beside a group", steps: "[{id: a, background: true}, {parallel: [{id: b}]}, {id: c}]", want: want{beside: map[string]int{"a": 2, "b": 0, "c": 0}}},
		{name: "two groups", steps: "[{parallel: [{id: a}, {id: b}]}, {parallel: [{id: c}, {id: d}]}]", want: want{beside: map[string]int{"a": 1, "b": 0, "c": 1, "d": 0}}},
		{name: "a group that isn't a list", steps: "[{parallel: x}, {id: a}]", want: want{beside: map[string]int{"a": 0}, problems: []string{"the parallel steps of job j are a sequence"}}},
		{name: "a step of a group that isn't a mapping", steps: "[{parallel: [x]}]", want: want{beside: map[string]int{}, problems: []string{"a step of job j is a mapping"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := Parse("ci.yml", []byte("on: push\njobs:\n  j:\n    steps: "+tt.steps+"\n"))
			require.NoError(t, err)
			beside := map[string]int{}
			var canceled []string
			for _, s := range w.Jobs[0].Steps {
				beside[s.ID] = s.Plumber.RunsBeside
				if s.Plumber.Canceled {
					canceled = append(canceled, s.ID)
				}
			}
			var problems []string
			for _, p := range w.Plumber.Problems {
				problems = append(problems, p.Message)
			}
			assert.Equal(t, tt.want, want{beside: beside, canceled: canceled, problems: problems})
		})
	}
}
