package mise

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/config"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
	"github.com/getplumber/plumber/v1/internal/report"
)

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(config.Default().Mise)
	assert.Equal(t, "mise", a.Name())
	assert.Empty(t, a.Provider())
	assert.Empty(t, a.Markers())
	assert.Empty(t, a.Flags())
}

func TestAnalyzerControls(t *testing.T) {
	t.Parallel()
	controls := New(config.Default().Mise).Controls()
	assert.Len(t, controls, 5)
	for _, c := range controls {
		assert.Empty(t, c.Checks, "%s: the mise block is off by default", c.Name)
	}
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	type want struct {
		codes    []string
		degraded []report.Degradation
		error    assert.ErrorAssertionFunc
	}
	broken := &fstest.MapFile{Data: []byte("[tools\n")}
	unread := func(path string) []report.Degradation {
		return []report.Degradation{{Subject: path, Reason: "line 1: toml: expected ']' to close table name"}}
	}
	tests := []struct {
		name   string
		files  fstest.MapFS
		exempt []string
		want   want
	}{
		{name: "no config", files: fstest.MapFS{".tool-versions": {}}, want: want{codes: []string{"MISE-CONFIG-1"}, error: assert.NoError}},
		{name: "a config", files: fstest.MapFS{"mise.toml": {}}, want: want{error: assert.NoError}},
		{name: "a config that can't be read", files: fstest.MapFS{"mise.toml": broken}, want: want{degraded: unread("mise.toml"), error: assert.NoError}},
		{
			name:   "nothing is said of an exempted one",
			files:  fstest.MapFS{"examples/a/mise.toml": broken, "mise.toml": {}},
			exempt: []string{"docs/*", "examples/**"},
			want:   want{error: assert.NoError},
		},
		{
			name:   "an exempted lockfile that a config needs",
			files:  fstest.MapFS{"a/mise.toml": {}, "a/mise.lock": broken, "examples/mise.toml": {}, "examples/mise.lock": broken},
			exempt: []string{"**.lock", "examples/**"},
			want:   want{degraded: unread("a/mise.lock"), error: assert.NoError},
		},
		{name: "an invalid glob", files: fstest.MapFS{}, exempt: []string{"[a"}, want: want{error: assert.Error}},
	}
	failing := analyzer.Input{Files: repository(t, nil, map[string]string{".mise": "x"}), FetchFiles: func(context.Context, []string) ([]string, error) { return nil, errors.New("no network") }}
	_, err := New(&configmise.Mise{}).Run(t.Context(), failing, nil)
	require.EqualError(t, err, "no network")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := configmise.Default()
			settings.Enabled, settings.Config.Required.Enabled, settings.ExemptPaths = true, true, tt.exempt
			a := New(settings)
			in := analyzer.Input{Files: tt.files, Degraded: &analyzer.Degraded{}, FetchFiles: fetchNothing, Tracked: tracksAll}
			found, err := a.Run(t.Context(), in, a.Controls())
			tt.want.error(t, err)
			var codes []string
			for _, f := range found.Findings {
				codes = append(codes, f.Code)
			}
			assert.Equal(t, tt.want.codes, codes)
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
		})
	}
}
