package mise

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := Analyzer{}
	assert.Equal(t, "mise", a.Name())
	assert.Equal(t, "mise", a.Block())
	assert.Contains(t, a.Paths(), "mise.toml")
}

func TestAnalyzerControls(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Mise.Enabled = true
	assert.Equal(t, []policy.Control{{Name: "mise"}}, Analyzer{}.Controls(cfg))
}

func TestAnalyzerApplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		in   analyzer.Input
		want bool
	}{
		{name: "offline, mise.toml", in: analyzer.Input{Files: fstest.MapFS{"mise.toml": {}}}, want: true},
		{name: "offline, .config/mise/config.toml", in: analyzer.Input{Files: fstest.MapFS{".config/mise/config.toml": {}}}, want: true},
		{name: "offline, .tool-versions", in: analyzer.Input{Files: fstest.MapFS{".tool-versions": {}}}, want: true},
		{name: "offline, mise.local.toml", in: analyzer.Input{Files: fstest.MapFS{"mise.local.toml": {}}}, want: true},
		{name: "offline, mise-tasks", in: analyzer.Input{Files: fstest.MapFS{"mise-tasks/build": {}}}, want: true},
		{name: "offline, no mise file", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}},
		{name: "GitHub", in: analyzer.Input{Provider: forge("github")}, want: true},
		{name: "GitLab", in: analyzer.Input{Provider: forge("gitlab")}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Analyzer{}.Applies(tt.in))
		})
	}
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	got, err := Analyzer{}.Run(t.Context(), analyzer.Input{Files: fstest.MapFS{"mise.toml": {}}}, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}
