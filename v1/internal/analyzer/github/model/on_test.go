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
		{name: "a string", yaml: "push\n", want: want{on: On{"push": {}}}},
		{name: "a sequence", yaml: "[push, pull_request]\n", want: want{on: On{"push": {}, "pull_request": {}}}},
		{
			name: "the tags of a push",
			yaml: "push:\n  tags: [v*]\nrelease:\n  tags-ignore: x\n",
			want: want{on: On{"push": {Tags: []string{"v*"}}, "release": {TagsIgnore: []string{"x"}}}},
		},
		{
			name: "a mapping",
			yaml: "push:\nworkflow_run:\n  workflows: [CI, Lint]\n",
			want: want{on: On{"push": {}, "workflow_run": {Workflows: []string{"CI", "Lint"}}}},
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
