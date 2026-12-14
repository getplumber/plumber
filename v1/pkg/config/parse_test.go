package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	t.Parallel()
	type want struct {
		settings map[string]any
		error    string
	}
	const v0 = `this is a v0 configuration: run "plumber config migrate" to rewrite it`
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{
			name: "v1 file",
			yaml: "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n",
			want: want{settings: map[string]any{
				"version": "3.0",
				"github":  map[string]any{"container": map[string]any{"enabled": false}},
			}},
		},
		{name: "empty file", yaml: "", want: want{error: `version is missing (want "3.0")`}},
		{name: "only a comment", yaml: "# only a comment\n", want: want{error: `version is missing (want "3.0")`}},
		{name: "version as a number", yaml: "version: 3.0\n", want: want{error: `version must be a string: write version: "3.0", in quotes`}},
		{name: "v0 version as a number", yaml: "version: 2.0\n", want: want{error: v0}},
		{name: "v0 version 1 as a number", yaml: "version: 1\n", want: want{error: v0}},
		{name: "version 2.0", yaml: "version: \"2.0\"\n", want: want{error: v0}},
		{name: "version 1.0", yaml: "version: \"1.0\"\n", want: want{error: v0}},
		{name: "top-level controls", yaml: "version: \"3.0\"\ncontrols: {}\n", want: want{error: v0}},
		{name: "engine", yaml: "version: \"3.0\"\nengine: {}\n", want: want{error: v0}},
		{name: "github controls in another case", yaml: "version: \"3.0\"\nGitHub:\n  controls: {}\n", want: want{error: v0}},
		{name: "gitlab controls", yaml: "version: \"3.0\"\ngitlab:\n  controls: {}\n", want: want{error: v0}},
		{name: "v0 file without version", yaml: "github:\n  controls: {}\n", want: want{error: v0}},
		{name: "unsupported version", yaml: "version: \"4.0\"\n", want: want{error: `unsupported version "4.0" (want "3.0")`}},
		{name: "broken YAML", yaml: "version: \"3.0\"\ngithub: [controls\n", want: want{error: "yaml: line "}},
		{name: "not a mapping", yaml: "- a\n", want: want{error: "cannot unmarshal"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Parse([]byte(tt.yaml))
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.settings, got)
		})
	}
}

func TestRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.yaml")
	require.NoError(t, os.WriteFile(valid, []byte("version: \"3.0\"\n"), 0o600))
	invalid := filepath.Join(dir, "invalid.yaml")
	require.NoError(t, os.WriteFile(invalid, []byte("version: \"2.0\"\n"), 0o600))
	type want struct {
		settings map[string]any
		is       error
		error    string
	}
	tests := []struct {
		name string
		path string
		want want
	}{
		{name: "valid file", path: valid, want: want{settings: map[string]any{"version": "3.0"}}},
		{name: "missing file", path: filepath.Join(dir, "missing.yaml"), want: want{is: fs.ErrNotExist, error: "read the configuration: open " + filepath.Join(dir, "missing.yaml")}},
		{name: "directory", path: dir, want: want{error: "read " + dir}},
		{name: "invalid file", path: invalid, want: want{error: "read " + invalid + ": this is a v0 configuration"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := Read(tt.path)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				if tt.want.is != nil {
					require.ErrorIs(t, err, tt.want.is)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.settings, got)
		})
	}
}
