package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
)

func TestEnvironments(t *testing.T) {
	t.Parallel()
	set := []model.Environment{{Name: "Prod", ProtectionRules: []model.ProtectionRule{{Type: "required_reviewers"}}}}
	at := func(e environment) []environment {
		e.Event, e.File, e.Line = "issues", "ci.yml", 3
		return []environment{e}
	}
	tests := []struct {
		name  string
		asked document.Environment
		set   []model.Environment
		want  []environment
	}{
		{name: "with rules", asked: document.Environment{Name: "prod"}, set: set, want: at(environment{Name: "prod", Known: true, Rules: []string{"required_reviewers"}})},
		{name: "that doesn't exist", asked: document.Environment{Name: "dev"}, set: set, want: at(environment{Name: "dev", Known: true, Rules: []string{}})},
		{name: "not read", asked: document.Environment{Name: "prod"}, want: at(environment{Name: "prod", Rules: []string{}})},
		{name: "in a workflow that isn't read", asked: document.Environment{Unread: "acme/ci/x.yml@v1"}, set: set, want: at(environment{Unread: "acme/ci/x.yml@v1", Rules: []string{}})},
		{name: "of a job that a stranger skips", asked: document.Environment{Name: "prod", Conditions: []string{"github.event_name == 'push'"}}, set: set, want: []environment{}},
		{name: "empty for this event", asked: document.Environment{Name: "${{ github.event_name == 'push' && 'prod' || '' }}"}, set: set, want: []environment{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tt.asked.File, tt.asked.Line = "ci.yml", 3
			assert.Equal(t, tt.want, environments(&document.Document{Environments: tt.set}, []document.Environment{tt.asked}, []stranger.Event{{Key: "issues", Name: "issues"}}))
		})
	}
}
