package mise

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/policy"
	"github.com/getplumber/plumber/v1/pkg/config"
)

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(config.Default().Mise)
	assert.Equal(t, "mise", a.Name())
	assert.Equal(t, "mise", a.Block())
	assert.Empty(t, a.Provider())
	assert.Contains(t, a.Paths(), "mise.toml")
	assert.Equal(t, a.Paths(), a.Markers())
	assert.Empty(t, a.Flags())
}

func TestAnalyzerControls(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Mise.Enabled = true
	assert.Equal(t, []policy.Control{{Name: "mise"}}, New(cfg.Mise).Controls())
}

func TestAnalyzerMarkers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		files fstest.MapFS
		want  bool
	}{
		{name: "mise.toml", files: fstest.MapFS{"mise.toml": {}}, want: true},
		{name: ".config/mise/config.toml", files: fstest.MapFS{".config/mise/config.toml": {}}, want: true},
		{name: ".tool-versions", files: fstest.MapFS{".tool-versions": {}}, want: true},
		{name: "mise.local.toml", files: fstest.MapFS{"mise.local.toml": {}}, want: true},
		{name: "mise-tasks", files: fstest.MapFS{"mise-tasks/build": {}}, want: true},
		{name: "no mise file", files: fstest.MapFS{".gitlab-ci.yml": {}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, analyzer.Found(tt.files, Analyzer{}.Markers()...))
		})
	}
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	got, err := Analyzer{}.Run(t.Context(), analyzer.Input{Files: fstest.MapFS{"mise.toml": {}}}, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
}
