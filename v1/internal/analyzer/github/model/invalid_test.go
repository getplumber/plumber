package model

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func TestValidate(t *testing.T) {
	t.Parallel()
	type want struct {
		problem *yamldoc.Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "valid", yaml: "name: 1\njobs: {}\n"},
		{name: "no jobs", yaml: "on: push\n"},
		{name: "a key twice", yaml: "on: push\nOn: x\n", want: want{problem: &yamldoc.Problem{Line: 2, Message: `the key "On" is already defined`}}},
		{name: "root isn't a mapping", yaml: "- a\n", want: want{problem: &yamldoc.Problem{Line: 1, Message: "a workflow is a mapping"}}},
		{name: "jobs isn't a mapping", yaml: "on: push\njobs: []\n", want: want{problem: &yamldoc.Problem{Line: 2, Message: "jobs is a mapping"}}},
		{name: "name isn't a string", yaml: "name: [a]\n", want: want{problem: &yamldoc.Problem{Line: 1, Message: "name is a string"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.problem, validate(node(t, tt.yaml)))
		})
	}
}

func TestValidateKeys(t *testing.T) {
	t.Parallel()
	type want struct {
		problem *yamldoc.Problem
	}
	twice := func(line int, key string) want {
		return want{problem: &yamldoc.Problem{Line: line, Message: `the key "` + key + `" is already defined`}}
	}
	notString := want{problem: &yamldoc.Problem{Line: 1, Message: "a key is a string"}}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none twice", yaml: "on: push\njobs:\n  a:\n    env: {no: a, off: b}\n"},
		{name: "same key", yaml: "on: push\non: pull_request\n", want: twice(2, "on")},
		{name: "another case", yaml: "on: push\nON: pull_request\n", want: twice(2, "ON")},
		{name: "quoted", yaml: "1: a\n\"1\": b\n", want: twice(2, "1")},
		{name: "in a step", yaml: "steps:\n  - run: a\n    run: b\n", want: twice(3, "run")},
		{name: "an alias of the key", yaml: "&k a: 1\n*k : 2\n", want: twice(2, "a")},
		{name: "a merge and an override", yaml: "x: &x {a: 1}\ny:\n  <<: *x\n  a: 2\n"},
		{name: "a sequence as a key", yaml: "? [a, b]\n: 1\n", want: notString},
		{name: "a key that contains itself", yaml: "? &a [*a]\n: 1\n", want: notString},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.problem, validateKeys(node(t, tt.yaml)))
		})
	}
}
