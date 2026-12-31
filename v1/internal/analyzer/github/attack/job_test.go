package attack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/finding"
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

func TestReaching(t *testing.T) {
	t.Parallel()
	w, err := model.Parse("ci.yml", []byte("on: issues\njobs:\n  a:\n    steps:\n      - uses: ./x\n"))
	require.NoError(t, err)
	doc := &document.Document{Workflows: []*model.Workflow{w}, Imports: document.Imports{Actions: []*model.Action{{
		Plumber: model.File{Path: "x", Reference: model.Reference{Path: "x"}}, Runs: model.Runs{Steps: []model.Step{{}}},
	}}}}
	place := doc.JobRuns()[0].Places[1]
	here, elsewhere := []finding.Place{{File: "ci.yml", Line: 5}}, []finding.Place{{File: "other.yml", Line: 5}}
	type want struct {
		refs       []string
		conditions []string
		reached    bool
	}
	tests := []struct {
		name  string
		texts []finding.Text
		want  want
	}{
		{name: "written in the file", texts: []finding.Text{{Ref: "a"}}, want: want{refs: []string{"a"}, reached: true}},
		{name: "one sent from here", texts: []finding.Text{{Ref: "a", Via: here}, {Ref: "b", Via: elsewhere}}, want: want{refs: []string{"a"}, reached: true}},
		{
			name:  "with the conditions of the one from here",
			texts: []finding.Text{{Ref: "a", Via: here, Conditions: []string{"c"}}, {Ref: "b", Via: elsewhere}},
			want:  want{refs: []string{"a"}, conditions: []string{"c"}, reached: true},
		},
		{name: "sent from both", texts: []finding.Text{{Ref: "a", Via: elsewhere}, {Ref: "a", Via: here}}, want: want{refs: []string{"a"}, reached: true}},
		{name: "sent from elsewhere", texts: []finding.Text{{Ref: "a", Via: elsewhere}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f, reached := reaching(finding.Finding{}.WithTexts(tt.texts), place)
			if !reached {
				f = finding.Finding{}
			}
			assert.Equal(t, tt.want, want{refs: f.Refs, conditions: f.Conditions, reached: reached})
		})
	}
}
