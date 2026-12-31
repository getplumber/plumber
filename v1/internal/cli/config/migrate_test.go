package config

import (
	"bytes"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//nolint:paralleltest // it changes the working directory
func TestNewMigrateCmd(t *testing.T) {
	t.Chdir(t.TempDir())
	const v0 = "version: \"2.0\"\ngitlab:\n  controls:\n    branchMustBeProtected:\n      enabled: false\n"
	const v0Comment = "# keep me\n" + v0
	require.NoError(t, os.WriteFile("v0.yaml", []byte(v0), 0o600))
	require.NoError(t, os.WriteFile("comment.yaml", []byte(v0Comment), 0o600))
	require.NoError(t, os.WriteFile("v1.yaml", []byte("version: \"3.0\"\n"), 0o600))
	require.NoError(t, os.WriteFile("unknown.yaml", []byte("github:\n  controls:\n    notAControl:\n      enabled: true\n"), 0o600))
	require.NoError(t, os.WriteFile("exists.yaml", []byte("old"), 0o600))
	type want struct {
		stdout string
		stderr string
		file   string
		absent string
		kept   string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "stdout", args: []string{"-c", "v0.yaml"}, want: want{stdout: "gitlab:", stderr: "Migrated v0.yaml to stdout.\n"}},
		{name: "stdout by name", args: []string{"-c", "v0.yaml", "-o", "-"}, want: want{stdout: "gitlab:", stderr: "Migrated v0.yaml to stdout.\n", absent: "-"}},
		{name: "comments", args: []string{"-c", "comment.yaml"}, want: want{stdout: "gitlab:", stderr: "Migrated comment.yaml to stdout.\nComments are not kept.\n"}},
		{name: "output", args: []string{"-c", "v0.yaml", "-o", "out.yaml"}, want: want{stderr: "Migrated v0.yaml to out.yaml.\n", file: "out.yaml"}},
		{name: "exists", args: []string{"-c", "v0.yaml", "-o", "exists.yaml"}, want: want{error: "exists.yaml already exists: use --force to overwrite it", kept: "exists.yaml"}},
		{name: "force", args: []string{"-c", "v0.yaml", "-o", "exists.yaml", "-f"}, want: want{stderr: "Migrated v0.yaml to exists.yaml.\n", file: "exists.yaml"}},
		{name: "current", args: []string{"-c", "v1.yaml", "-o", "never.yaml"}, want: want{stderr: "v1.yaml is already a v1 configuration. Nothing to do.\n", absent: "never.yaml"}},
		{name: "unknown", args: []string{"-c", "unknown.yaml"}, want: want{error: "migrate unknown.yaml: these keys have no v1 name: github.controls.notAControl"}},
		{name: "no file", want: want{error: "no .plumber.yaml in the working directory or its parents: name a file with -c"}},
		{name: "missing file", args: []string{"-c", "missing.yaml"}, want: want{error: "read missing.yaml"}},
		{name: "argument", args: []string{"x"}, want: want{error: `unknown command "x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newMigrateCmd()
			cmd.SilenceUsage = true
			cmd.SilenceErrors = true
			var stdout, stderr bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(&stderr)
			cmd.SetArgs(tt.args)
			err := cmd.Execute()
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				assert.Empty(t, stdout.String())
				if tt.want.kept != "" {
					data, readErr := os.ReadFile(tt.want.kept)
					require.NoError(t, readErr)
					assert.Equal(t, "old", string(data))
				}
				return
			}
			require.NoError(t, err)
			assert.Contains(t, stdout.String(), tt.want.stdout)
			if tt.want.stdout == "" {
				assert.Empty(t, stdout.String())
			}
			assert.Equal(t, tt.want.stderr, stderr.String())
			if tt.want.file != "" {
				data, err := os.ReadFile(tt.want.file)
				require.NoError(t, err)
				assert.Contains(t, string(data), "version: \"3.0\"\n")
			}
			if tt.want.absent != "" {
				assert.NoFileExists(t, tt.want.absent)
			}
		})
	}
}
