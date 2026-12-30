package attack

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/finding"
)

func TestFinder(t *testing.T) {
	t.Parallel()
	finds := func(grade finding.Path) Kind[string] {
		return func(_ context.Context, doc string, findings []finding.Finding) ([]finding.Path, error) {
			assert.Equal(t, "doc", doc)
			assert.Len(t, findings, 1)
			return []finding.Path{grade}, nil
		}
	}
	fails := func(context.Context, string, []finding.Finding) ([]finding.Path, error) {
		return nil, errors.New("boom")
	}
	type want struct {
		paths []finding.Path
		error assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		kinds []Kind[string]
		want  want
	}{
		{name: "no kind", want: want{error: assert.NoError}},
		{name: "the paths of each kind, in order", kinds: []Kind[string]{finds(finding.Path{Grade: "D"}), finds(finding.Path{Grade: "C"})}, want: want{paths: []finding.Path{{Grade: "D"}, {Grade: "C"}}, error: assert.NoError}},
		{name: "a kind that fails", kinds: []Kind[string]{finds(finding.Path{Grade: "D"}), fails}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			paths, err := Finder("doc", tt.kinds...)(t.Context(), []finding.Finding{{Code: "X-1"}})
			tt.want.error(t, err)
			assert.Equal(t, tt.want.paths, paths)
		})
	}
}

func TestLinkOf(t *testing.T) {
	t.Parallel()
	got := LinkOf(finding.Finding{Code: "X-1", File: "ci.yml", Line: 3, Refs: []string{"TOKEN"}, Message: "left out"})
	assert.Equal(t, Link{Code: "X-1", File: "ci.yml", Line: 3, Refs: []string{"TOKEN"}}, got)
}

func TestToolLinks(t *testing.T) {
	t.Parallel()
	installs := []finding.Install{{Tool: "node"}}
	tests := []struct {
		name     string
		findings []finding.Finding
		want     []ToolLink
	}{
		{name: "no finding"},
		{name: "only the findings about a tool", findings: []finding.Finding{{Code: "X-1"}, {Code: "X-2", Installs: installs}}, want: []ToolLink{{Link: Link{Code: "X-2"}, Installs: installs}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, ToolLinks(tt.findings))
		})
	}
}
