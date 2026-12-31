package config

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	plumberconfig "github.com/getplumber/plumber/v1/internal/config"
	"github.com/getplumber/plumber/v1/internal/config/loader"
)

//nolint:paralleltest // it changes the working directory
func TestNewGenerateCmd(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile("exists.yaml", []byte("old"), 0o600))
	type want struct {
		stdout string
		file   string
		error  string
	}
	tests := []struct {
		name string
		args []string
		want want
	}{
		{name: "default file", want: want{stdout: "Generated .plumber.yaml from the built-in default.\n", file: plumberconfig.DefaultFile}},
		{name: "named file", args: []string{"-o", "custom.yaml"}, want: want{stdout: "Generated custom.yaml from the built-in default.\n", file: "custom.yaml"}},
		{name: "stdout, and no file", args: []string{"-o", "-", "--providers", "mise"}, want: want{stdout: "version: \"3.0\"\n"}},
		{name: "existing file", args: []string{"--output", "exists.yaml"}, want: want{error: "exists.yaml already exists: use --force to overwrite it"}},
		{name: "force", args: []string{"-o", "exists.yaml", "--force"}, want: want{stdout: "Generated exists.yaml from the built-in default.\n", file: "exists.yaml"}},
		{
			name: "providers",
			args: []string{"-o", "mise.yaml", "--providers", "mise"},
			want: want{stdout: "Generated mise.yaml from the built-in default.\n", file: "mise.yaml"},
		},
		{name: "unknown provider", args: []string{"--providers", "github,bitbucket"}, want: want{error: `unknown provider "bitbucket" (want github, gitlab, mise)`}},
		{name: "argument", args: []string{"x"}, want: want{error: `unknown command "x"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stdout, err := execute(t, newGenerateCmd, tt.args...)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			if tt.want.file == "" {
				assert.True(t, strings.HasPrefix(stdout, tt.want.stdout))
				assert.NoFileExists(t, "-")
				return
			}
			assert.Equal(t, tt.want.stdout, stdout)
			data, err := os.ReadFile(tt.want.file)
			require.NoError(t, err)
			assert.Contains(t, string(data), "version: \"3.0\"\n")
		})
	}
}

func TestWriteConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		content string
		error   string
	}
	tests := []struct {
		name     string
		existing string
		path     string
		force    bool
		want     want
	}{
		{name: "new file", path: "new.yaml", want: want{content: "new"}},
		{name: "existing file", existing: "old content", path: "old.yaml", want: want{error: "old.yaml already exists"}},
		{name: "force truncates", existing: "old content", path: "old.yaml", force: true, want: want{content: "new"}},
		{name: "missing directory", path: filepath.Join("missing", "new.yaml"), want: want{error: "write the configuration"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), tt.path)
			if tt.existing != "" {
				require.NoError(t, os.WriteFile(path, []byte(tt.existing), 0o600))
			}
			err := writeConfig(path, []byte("new"), tt.force)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			data, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, tt.want.content, string(data))
		})
	}
}

func TestEncode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		providers []string
		want      []string
	}{
		{name: "every provider", providers: providerKeys, want: []string{"version", "analyze", "github", "gitlab", "mise", "capabilities"}},
		{name: "some providers", providers: []string{"mise", "github"}, want: []string{"version", "analyze", "github", "mise", "capabilities"}},
		{name: "no provider", want: []string{"version", "analyze", "capabilities"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			data, err := encode(plumberconfig.Default(), tt.providers)
			require.NoError(t, err)
			var doc yaml.Node
			require.NoError(t, yaml.Unmarshal(data, &doc))
			var keys []string
			for pair := range slices.Chunk(doc.Content[0].Content, 2) {
				keys = append(keys, pair[0].Value)
			}
			assert.Equal(t, tt.want, keys)
			cfg, _, err := loader.New().Load(writeFile(t, string(data)))
			require.NoError(t, err)
			changes, err := diff(plumberconfig.Default(), cfg)
			require.NoError(t, err)
			assert.Empty(t, changes)
			again, err := encode(cfg, tt.providers)
			require.NoError(t, err)
			assert.Equal(t, string(data), string(again))
		})
	}
}

func TestSettingsOf(t *testing.T) {
	t.Parallel()
	type inner struct {
		Size *int `json:"size"`
	}
	type outer struct {
		Name  string                 `json:"name"`
		Inner *inner                 `json:"inner,omitzero"`
		Tags  []string               `json:"tags,omitempty"`
		Score plumberconfig.MinScore `json:"score"`
		Skip  float64                `json:"-"`
	}
	type want struct {
		settings map[string]any
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{
			name:  "nothing set, every key kept",
			value: outer{},
			want:  want{settings: map[string]any{"name": "", "inner": nil, "tags": []any{}, "score": 0.0}, error: assert.NoError},
		},
		{
			name:  "everything set",
			value: outer{Name: "a", Inner: &inner{Size: new(2)}, Tags: []string{"x"}, Score: 71},
			want: want{
				settings: map[string]any{"name": "a", "inner": map[string]any{"size": 2.0}, "tags": []any{"x"}, "score": 71.0},
				error:    assert.NoError,
			},
		},
		{name: "unsupported value", value: struct{ C chan int }{C: make(chan int)}, want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := settingsOf(reflect.ValueOf(tt.value))
			tt.want.error(t, err)
			assert.Equal(t, tt.want.settings, got)
		})
	}
}
