package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOn(t *testing.T) {
	t.Parallel()
	type want struct {
		on On
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none"},
		{name: "a string", yaml: "push\n", want: want{on: On{"push": {Plumber: EventFacts{Line: 1}}}}},
		{name: "a sequence", yaml: "[push, pull_request]\n", want: want{on: On{"push": {Plumber: EventFacts{Line: 1}}, "pull_request": {Plumber: EventFacts{Line: 1}}}}},
		{
			name: "the tags of a push",
			yaml: "push:\n  tags: [v*]\nrelease:\n  tags-ignore: x\n",
			want: want{on: On{"push": {Tags: []string{"v*"}, Plumber: EventFacts{Line: 1}}, "release": {TagsIgnore: []string{"x"}, Plumber: EventFacts{Line: 3}}}},
		},
		{
			name: "a mapping",
			yaml: "push:\nworkflow_run:\n  workflows: [CI, Lint]\n  types: [completed]\n",
			want: want{on: On{"push": {Plumber: EventFacts{Line: 1}}, "workflow_run": {Types: []string{"completed"}, Workflows: []string{"CI", "Lint"}, Plumber: EventFacts{Line: 2}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.on, on(node(t, tt.yaml)))
		})
	}
}

func TestOnEvents(t *testing.T) {
	t.Parallel()
	type want struct {
		events []string
	}
	tests := []struct {
		name string
		on   On
		want want
	}{
		{name: "sorted", on: On{"push": {}, "fork": {}}, want: want{events: []string{"fork", "push"}}},
		{name: "none", want: want{events: []string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.events, tt.on.Events())
		})
	}
}
