package config

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plumber.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func execute(t *testing.T, newCmd func() *cobra.Command, envPath string, args ...string) (string, error) {
	t.Helper()
	t.Setenv("PLUMBER_CONFIG", envPath)
	cmd := newCmd()
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

//nolint:paralleltest // it sets PLUMBER_CONFIG, which the whole package shares
func TestValidate(t *testing.T) {
	valid := writeFile(t, "version: \"3.0\"\n")
	invalid := writeFile(t, "version: \"2.0\"\n")
	depthGate := writeFile(t, "version: \"3.0\"\nanalyze:\n  min_score:\n    depth: C\n")
	type want struct {
		stdout string
		error  string
	}
	tests := []struct {
		name    string
		envPath string
		args    []string
		want    want
	}{
		{name: "valid file", args: []string{"-c", valid}, want: want{stdout: "Configuration " + valid + " is valid.\n"}},
		{name: "long flag", args: []string{"--config", valid}, want: want{stdout: "Configuration " + valid + " is valid.\n"}},
		{name: "PLUMBER_CONFIG names the file", envPath: valid, want: want{stdout: "Configuration " + valid + " is valid.\n"}},
		{name: "-c wins over PLUMBER_CONFIG", envPath: invalid, args: []string{"-c", valid}, want: want{stdout: "Configuration " + valid + " is valid.\n"}},
		{name: "invalid file", args: []string{"-c", invalid}, want: want{error: "plumber config migrate"}},
		{
			name: "depth gate at depth 0",
			args: []string{"-c", depthGate},
			want: want{error: "read " + depthGate + ": min_score: a depth gate needs resolve_depth above 0"},
		},
		{name: "missing file", args: []string{"-c", filepath.Join(t.TempDir(), "missing.yaml")}, want: want{error: "missing.yaml"}},
		{name: "argument", args: []string{"-c", valid, "x"}, want: want{error: `unknown command "x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, err := execute(t, newValidateCmd, tt.envPath, tt.args...)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.stdout, stdout)
		})
	}
}

func TestValidateDefaultFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	_, err := execute(t, newValidateCmd, "")
	require.EqualError(t, err, "no .plumber.yaml in the working directory or its parents: name a file with -c")
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".plumber.yaml"), []byte("version: \"3.0\"\n"), 0o600))
	stdout, err := execute(t, newValidateCmd, "")
	require.NoError(t, err)
	assert.Equal(t, "Configuration "+filepath.Join(dir, ".plumber.yaml")+" is valid.\n", stdout)
}
