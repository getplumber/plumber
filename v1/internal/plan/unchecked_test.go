package plan

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestDisabledPathChecks(t *testing.T) {
	t.Parallel()
	run := check.Control{Name: "workflow.run", Off: []check.Off{{Check: "workflow.run.b", Key: "workflow.run.b"}, {Check: "workflow.run.c", Key: "workflow.run.c"}}}
	uses := check.Control{Name: "workflow.uses", Off: []check.Off{{Check: "workflow.uses.d", Key: "workflow.uses"}, {Check: "workflow.uses.e", Key: "workflow.uses"}}}
	f := fake{name: "github", pathChecks: []string{"workflow.run.a", "workflow.run.b", "workflow.uses.d", "workflow.uses.e"}}
	tests := []struct {
		name       string
		controls   []check.Control
		only, skip []string
		offline    bool
		want       []string
	}{
		{name: "a check, and a whole control once", controls: []check.Control{run, uses}, want: []string{"github.workflow.run.b", "github.workflow.uses"}},
		{name: "the whole block", controls: []check.Control{{Name: "workflow.run", Off: []check.Off{{Check: "workflow.run.a"}, {Check: "workflow.run.b"}}}}, want: []string{"github"}},
		{name: "a control left out by --skip-controls", controls: []check.Control{run, uses}, skip: []string{"github.workflow.uses"}, want: []string{"github.workflow.run.b"}},
		{name: "a control that --controls doesn't name", controls: []check.Control{run, uses}, only: []string{"github.workflow.uses"}, want: []string{"github.workflow.uses"}},
		{
			name: "offline, a check that needs the provider", offline: true,
			controls: []check.Control{{Name: "workflow.run", Off: []check.Off{{Check: "workflow.run.a", Key: "workflow.run.a", Needs: []check.Need{{Name: "advisories"}}}, {Check: "workflow.run.b", Key: "workflow.run.b"}}}},
			want:     []string{"github.workflow.run.b"},
		},
		{name: "no control"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, disabledPathChecks(step{analyzer: f, controls: tt.controls}, tt.offline, tt.only, tt.skip))
		})
	}
}

func TestPlanUncheckedIn(t *testing.T) {
	t.Parallel()
	finder := func(err error, paths ...finding.Path) analyzer.PathFinder {
		return func(_ context.Context, findings []finding.Finding) ([]finding.Path, error) {
			assert.Equal(t, finding.AnyTool(), findings[0].Installs[0])
			return paths, err
		}
	}
	tests := []struct {
		name    string
		tools   []string
		finders map[string]analyzer.PathFinder
		want    []string
		error   assert.ErrorAssertionFunc
	}{
		{name: "a job that installs tools", tools: []string{"mise"}, finders: map[string]analyzer.PathFinder{"github": finder(nil, finding.Path{}), "mise": nil}, want: []string{"github.x", "mise"}, error: assert.NoError},
		{name: "no such job", tools: []string{"mise"}, finders: map[string]analyzer.PathFinder{"github": finder(nil)}, want: []string{"github.x"}, error: assert.NoError},
		{name: "every tool is checked", finders: map[string]analyzer.PathFinder{"github": finder(errors.New("not asked"))}, want: []string{"github.x"}, error: assert.NoError},
		{name: "an error", tools: []string{"mise"}, finders: map[string]analyzer.PathFinder{"github": finder(errors.New("failed"))}, error: func(t assert.TestingT, err error, _ ...any) bool {
			return assert.EqualError(t, err, "github: failed")
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := (&Plan{unchecked: []string{"github.x"}, uncheckedTools: tt.tools}).uncheckedIn(t.Context(), tt.finders)
			tt.error(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
