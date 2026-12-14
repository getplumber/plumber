package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
)

func writeFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plumber.yaml")
	require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
	return path
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		change func(c *plumberconfig.Config)
		is     error
		error  string
	}
	tests := []struct {
		name     string
		body     string
		missing  bool
		required bool
		want     want
	}{
		{
			name: "control turned off",
			body: "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n",
			want: want{change: func(c *plumberconfig.Config) { c.Github.Container.Enabled = false }},
		},
		{name: "missing default file", missing: true, want: want{change: func(*plumberconfig.Config) {}}},
		{name: "missing required file", missing: true, required: true, want: want{is: fs.ErrNotExist, error: "missing.yaml"}},
		{
			name: "unknown key",
			body: "version: \"3.0\"\ngithub:\n  container:\n    not_a_real_option: true\n",
			want: want{error: `plumber.yaml: decode the configuration: json: unknown field "not_a_real_option"`},
		},
		{name: "v0 file", body: "version: \"2.0\"\n", want: want{error: "plumber config migrate"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "missing.yaml")
			if !tt.missing {
				path = writeFile(t, tt.body)
			}
			got, err := Load(viper.New(), path, tt.required)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				if tt.want.is != nil {
					require.ErrorIs(t, err, tt.want.is)
				}
				return
			}
			require.NoError(t, err)
			want := plumberconfig.Default()
			tt.want.change(want)
			assert.Equal(t, want, got)
		})
	}
}

func TestAddConfigFlag(t *testing.T) {
	t.Parallel()
	type want struct {
		path string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "default", want: want{path: DefaultFile}},
		{name: "short", args: []string{"-c", "a.yaml"}, want: want{path: "a.yaml"}},
		{name: "long", args: []string{"--config", "b.yaml"}, want: want{path: "b.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var path string
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			AddConfigFlag(flags, &path)
			require.NoError(t, flags.Parse(tt.args))
			assert.Equal(t, tt.want.path, path)
		})
	}
}
