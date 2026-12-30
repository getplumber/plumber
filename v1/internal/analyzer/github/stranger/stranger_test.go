package stranger

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

func TestEventsOf(t *testing.T) {
	t.Parallel()
	const file = "deploy.yml"
	tests := []struct {
		name string
		on   string
		want []Event
	}{
		{
			name: "an event", on: "{issues: {types: [opened]}}",
			want: []Event{{Key: "issues", Name: "issues", File: file, Line: 1, Types: []string{"opened"}, Upstream: Upstream{Types: []string{}}}},
		},
		{
			name: "one for each event of the workflow before", on: "{workflow_run: {workflows: [ci]}}",
			want: []Event{
				{Key: "workflow_run after pull_request", Name: "workflow_run", File: file, Line: 1, Types: []string{}, Upstream: Upstream{Event: "pull_request", State: "active", Types: []string{}}},
				{Key: "workflow_run after push", Name: "workflow_run", File: file, Line: 1, Types: []string{}, Upstream: Upstream{Event: "push", State: "active", Types: []string{}}},
			},
		},
		{name: "a workflow that isn't there", on: "{workflow_run: {workflows: [other]}}", want: []Event{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			w, err := model.Parse(file, []byte("on: "+tt.on+"\njobs: {}\n"))
			require.NoError(t, err)
			before, err := model.Parse("ci.yml", []byte("name: ci\non: [push, pull_request]\njobs: {}\n"))
			require.NoError(t, err)
			doc := &document.Document{Workflows: []*model.Workflow{w, before}, WorkflowStates: []model.WorkflowState{{Path: "ci.yml", State: "active"}}}
			assert.ElementsMatch(t, tt.want, EventsOf(doc, w))
		})
	}
}

func TestConditionsOf(t *testing.T) {
	t.Parallel()
	fork := Event{Key: "fork", Name: "workflow_run", Upstream: Upstream{Event: "pull_request"}}
	push := Event{Key: "push", Name: "workflow_run", Upstream: Upstream{Event: "push"}}
	target := Event{Key: "target", Name: "pull_request_target"}
	comment := Event{Key: "comment", Name: "issue_comment"}
	none := []string{}
	tests := []struct {
		name string
		ifs  []string
		want []Condition
	}{
		{
			name: "only this repository", ifs: []string{"github.event.workflow_run.head_repository.full_name == github.repository"},
			want: []Condition{{Text: "github.event.workflow_run.head_repository.full_name == github.repository", Excludes: []string{"fork", "target", "comment"}, Always: []string{"push"}}},
		},
		{
			name: "only this owner", ifs: []string{"github.event.workflow_run.head_repository.owner.login == github.repository_owner"},
			want: []Condition{{Text: "github.event.workflow_run.head_repository.owner.login == github.repository_owner", Excludes: []string{"fork", "target", "comment"}, Always: []string{"push"}}},
		},
		{name: "twice", ifs: []string{"vars.X", "vars.X"}, want: []Condition{{Text: "vars.X", Excludes: none, Always: none}}},
		{name: "none", want: []Condition{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ConditionsOf(tt.ifs, []Event{fork, push, target, comment}))
		})
	}
}
