package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

func TestNewCmd(t *testing.T) {
	t.Parallel()
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "no subcommand prints the help", args: nil, want: want{stdout: "validate"}},
		{name: "validate reads the named file", args: []string{"validate", "-c", "missing.yaml"}, want: want{error: "missing.yaml"}},
		{name: "diff reads the named file", args: []string{"diff", "-c", "missing.yaml"}, want: want{error: "missing.yaml"}},
		{name: "migrate reads the named file", args: []string{"migrate", "-c", "missing.yaml"}, want: want{error: "read missing.yaml"}},
		{name: "generate writes the named file", args: []string{"generate", "-o", filepath.Join("missing", "x.yaml")}, want: want{error: "write the configuration"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := NewCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&bytes.Buffer{})
			cmd.SetArgs(tt.args)
			err := cmd.Execute()
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Contains(t, out.String(), tt.want.stdout)
		})
	}
}

//nolint:paralleltest // it changes the working directory
func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("PLUMBER_CONFIG", "")
	valid := writeFile(t, "version: \"3.0\"\n")
	invalid := writeFile(t, "version: \"2.0\"\n")
	type want struct {
		path  string
		error string
	}
	tests := []struct {
		name string
		opts env.LoaderOptions
		want want
	}{
		{name: "named file", opts: env.LoaderOptions{Config: valid}, want: want{path: valid}},
		{name: "invalid file", opts: env.LoaderOptions{Config: invalid}, want: want{error: "plumber config migrate"}},
		{name: "no file", want: want{error: "no .plumber.yaml in the working directory or its parents: name a file with -c"}},
		{name: "no config", opts: env.LoaderOptions{NoConfig: true}, want: want{error: "no .plumber.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, path, err := load(env.New(), tt.opts)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, plumberconfig.Default(), cfg)
			assert.Equal(t, tt.want.path, path)
		})
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, plumberconfig.DefaultFile), []byte("version: \"3.0\"\n"), 0o600))
	_, path, err := load(env.New(), env.LoaderOptions{})
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(dir, plumberconfig.DefaultFile), path)
}
