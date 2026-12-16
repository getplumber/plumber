package config

import (
	"encoding/json/v2"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/env"
	plumberconfig "github.com/getplumber/plumber/v1/pkg/config"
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
			cfg, _, err := env.New().Load(env.LoaderOptions{Config: writeFile(t, string(data))})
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

func TestYamlNode(t *testing.T) {
	t.Parallel()
	type pair struct {
		Name string  `json:"name"`
		Size *int    `json:"size"`
		Tags []int   `json:"tags,omitempty"`
		Skip float64 `json:"-"`
	}
	type want struct {
		yaml         string
		marshalError bool
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "struct in field order", value: pair{Name: "a"}, want: want{yaml: "name: a\nsize: null\ntags: []\n"}},
		{name: "pointer to struct", value: &pair{Name: "b", Size: new(2), Tags: []int{1}}, want: want{yaml: "name: b\nsize: 2\ntags:\n    - 1\n"}},
		{name: "marshaler", value: plumberconfig.MinScore(71), want: want{yaml: "71\n"}},
		{name: "unsupported value", value: make(chan int), want: want{marshalError: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			node, err := yamlNode(reflect.ValueOf(tt.value))
			if tt.want.marshalError {
				_, ok := errors.AsType[*json.SemanticError](err)
				assert.True(t, ok, "want a *json.SemanticError, got %v", err)
				return
			}
			require.NoError(t, err)
			out, err := yaml.Marshal(node)
			require.NoError(t, err)
			assert.Equal(t, tt.want.yaml, string(out))
		})
	}
}

func TestLeafNode(t *testing.T) {
	t.Parallel()
	type want struct {
		yaml         string
		marshalError bool
	}
	tests := []struct {
		name  string
		value any
		want  want
	}{
		{name: "string", value: "3.0", want: want{yaml: "\"3.0\"\n"}},
		{name: "nil pointer", value: (*int)(nil), want: want{yaml: "null\n"}},
		{name: "nil slice", value: []string(nil), want: want{yaml: "[]\n"}},
		{name: "unsupported value", value: func() {}, want: want{marshalError: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			node, err := leafNode(reflect.ValueOf(tt.value))
			if tt.want.marshalError {
				_, ok := errors.AsType[*json.SemanticError](err)
				assert.True(t, ok, "want a *json.SemanticError, got %v", err)
				return
			}
			require.NoError(t, err)
			out, err := yaml.Marshal(node)
			require.NoError(t, err)
			assert.Equal(t, tt.want.yaml, string(out))
		})
	}
}
