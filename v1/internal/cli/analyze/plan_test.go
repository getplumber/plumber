package analyze

import (
	"path/filepath"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/registry"
	"github.com/getplumber/plumber/v1/pkg/config"
)

//nolint:paralleltest // sandbox sets the git variables, which forbids t.Parallel
func TestAnalyzeCommandNewPlan(t *testing.T) {
	sandbox(t)
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Setenv("GIT_CEILING_DIRECTORIES", work)
	writeFile(t, filepath.Join(work, ".github", "workflows", "ci.yml"), "jobs: {}\n")
	t.Chdir(work)
	type want struct {
		error     assert.ErrorAssertionFunc
		analyzers []string
	}
	tests := []struct {
		name string
		args []string
		opts analyzeOptions
		want want
	}{
		{name: "offline, the analyzers of the working directory", opts: analyzeOptions{Offline: true}, want: want{error: assert.NoError, analyzers: []string{"github"}}},
		{name: "offline, a bad control closes the workspace", opts: analyzeOptions{Offline: true, Controls: []string{"bogus"}}, want: want{error: errorContains("unknown control names: bogus")}},
		{name: "remote, the analyzers of the provider", args: []string{"o/r"}, opts: analyzeOptions{Provider: "github"}, want: want{error: assert.NoError, analyzers: []string{"github"}}},
		{name: "remote, a bad control closes the provider", args: []string{"o/r"}, opts: analyzeOptions{Provider: "github", Controls: []string{"bogus"}}, want: want{error: errorContains("unknown control names: bogus")}},
		{name: "remote, no provider", args: []string{"o/r"}, want: want{error: errorContains("o/r names no host")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := zerolog.Nop()
			c := &analyzeCommand{log: &logger, opts: tt.opts, env: newAnalyzeCommand(&logger).env}
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			plan, err := c.newPlan(cmd, tt.args, registry.Build(config.Default()))
			tt.want.error(t, err)
			if err != nil {
				return
			}
			t.Cleanup(func() { assert.NoError(t, plan.Close()) })
			assert.Equal(t, tt.want.analyzers, plan.Analyzers())
		})
	}
}
