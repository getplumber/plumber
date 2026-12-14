package env

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config"
)

func TestNew(t *testing.T) {
	type want struct {
		value string
	}
	tests := []struct {
		name  string
		env   string
		value string
		key   string
		want  want
	}{
		{name: "key reads PLUMBER_<KEY>", env: "PLUMBER_LOG_LEVEL", value: "debug", key: "log_level", want: want{value: "debug"}},
		{name: "no prefix, not read", env: "LOG_LEVEL", value: "debug", key: "log_level", want: want{value: ""}},
		{name: "PLUMBER_CONFIG names the file", env: "PLUMBER_CONFIG", value: "custom.yaml", key: ConfigKey, want: want{value: "custom.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(tt.env, tt.value)
			assert.Equal(t, tt.want.value, New().GetString(tt.key))
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	write := func(name, body string) string {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600))
		return name
	}
	off := write("off.yaml", "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n")
	noExt := write("custom", "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n")
	upper := write("upper.yaml", "version: \"3.0\"\nGitHub:\n  Container:\n    Enabled: false\n")
	unknown := write("unknown.yaml", "version: \"3.0\"\ngithub:\n  container:\n    not_a_real_option: true\n")
	emptyControls := write("controls.yaml", "version: \"3.0\"\ncontrols: {}\n")
	empty := write("empty.yaml", "")
	broken := write("broken.yaml", "version: \"3.0\"\ngithub: [controls\n")
	list := write("list.yaml", "- a\n")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
	type want struct {
		change func(c *config.Config)
		is     error
		error  string
	}
	tests := []struct {
		name        string
		path        string
		envPath     string
		defaultFile string
		want        want
	}{
		{name: "PLUMBER_CONFIG names the file", envPath: off, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }}},
		{name: "the flag wins over PLUMBER_CONFIG", path: off, envPath: "missing.yaml", want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }}},
		{name: "missing file in PLUMBER_CONFIG", envPath: "missing.yaml", want: want{is: fs.ErrNotExist, error: "open missing.yaml"}},
		{name: "named file", path: off, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }}},
		{name: "file without extension", path: noExt, want: want{change: func(c *config.Config) { c.Github.Container.Enabled = false }}},
		{name: "uppercase keys", path: upper, want: want{error: `read upper.yaml: key "GitHub" must be snake_case: write "github"`}},
		{name: "v0 empty controls", path: emptyControls, want: want{error: "read controls.yaml: this is a v0 configuration"}},
		{name: "no path, no default file", want: want{change: func(*config.Config) {}}},
		{
			name:        "no path, default file",
			defaultFile: "version: \"3.0\"\ngitlab:\n  container:\n    enabled: false\n",
			want:        want{change: func(c *config.Config) { c.Gitlab.Container.Enabled = false }},
		},
		{name: "no path, invalid default file", defaultFile: "version: \"2.0\"\n", want: want{error: "read .plumber.yaml: this is a v0 configuration"}},
		{name: "missing named file", path: "missing.yaml", want: want{is: fs.ErrNotExist, error: "read the configuration: open missing.yaml"}},
		{name: "missing default file named", path: config.DefaultFile, want: want{is: fs.ErrNotExist, error: config.DefaultFile}},
		{name: "empty file", path: empty, want: want{error: `read empty.yaml: version is missing (want "3.0")`}},
		{name: "broken YAML", path: broken, want: want{error: "read broken.yaml: parse the configuration: yaml: line "}},
		{name: "not a mapping", path: list, want: want{error: "read list.yaml: parse the configuration: "}},
		{name: "directory", path: "sub", want: want{error: "read the configuration: "}},
		{name: "unknown key", path: unknown, want: want{error: `read unknown.yaml: unknown key "github.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NoError(t, os.RemoveAll(filepath.Join(dir, config.DefaultFile)))
			if tt.defaultFile != "" {
				write(config.DefaultFile, tt.defaultFile)
			}
			t.Setenv("PLUMBER_CONFIG", tt.envPath)
			got, err := Load(New(), tt.path)
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				if tt.want.is != nil {
					require.ErrorIs(t, err, tt.want.is)
				}
				return
			}
			require.NoError(t, err)
			want := config.Default()
			tt.want.change(want)
			assert.Equal(t, want, got)
		})
	}
}
