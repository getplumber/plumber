package config

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/pkg/config/github"
)

func readViper(t *testing.T, src string) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(src)))
	return v
}

func decode(t *testing.T, src string) (*Config, error) {
	t.Helper()
	got := Default()
	return got, readViper(t, src).Unmarshal(got, DecoderConfig)
}

func TestDecoderConfig(t *testing.T) {
	t.Parallel()
	type want struct {
		change func(c *Config)
		error  string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "empty file", want: want{change: func(*Config) {}}},
		{
			name: "analyze options",
			yaml: "version: \"3.0\"\nanalyze:\n  resolve_depth: max\n  min_score: A\n  min_points: 80\n",
			want: want{change: func(c *Config) {
				c.Analyze.ResolveDepth = ResolveDepth{Max: true}
				c.Analyze.MinScore = &MinScore{Overall: "A"}
				c.Analyze.MinPoints = new(float64(80))
			}},
		},
		{name: "resolve depth as a number", yaml: "analyze:\n  resolve_depth: 2\n", want: want{change: func(c *Config) { c.Analyze.ResolveDepth = ResolveDepth{Levels: 2} }}},
		{
			name: "score letters per stage",
			yaml: "analyze:\n  min_score:\n    static: A\n    depth: C\n",
			want: want{change: func(c *Config) { c.Analyze.MinScore = &MinScore{Static: "A", Depth: "C"} }},
		},
		{
			name: "check turned off, its other keys kept",
			yaml: "github:\n  container:\n    forbidden_tags:\n      enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Container.ForbiddenTags.Enabled = false }},
		},
		{
			name: "control turned off, its checks kept",
			yaml: "github:\n  container:\n    enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Container.Enabled = false }},
		},
		{
			name: "key in another case",
			yaml: "GitHub:\n  Container:\n    Enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Container.Enabled = false }},
		},
		{
			name: "list replaced",
			yaml: "gitlab:\n  container:\n    forbidden_tags:\n      tags: [edge]\n",
			want: want{change: func(c *Config) { c.Gitlab.Container.ForbiddenTags.Tags = []string{"edge"} }},
		},
		{
			name: "list of objects replaced",
			yaml: "github:\n  pipeline:\n    authorized_runners: {authorized_runners: [{group: g}]}\n",
			want: want{change: func(c *Config) {
				c.Github.Pipeline.AuthorizedRunners.AuthorizedRunners = []github.AuthorizedRunner{{Group: "g"}}
			}},
		},
		{
			name: "check off by default turned on",
			yaml: "gitlab:\n  merge_request:\n    approval_coverage:\n      enabled: true\n",
			want: want{change: func(c *Config) { c.Gitlab.MergeRequest.ApprovalCoverage.Enabled = true }},
		},
		{
			name: "mise and capabilities",
			yaml: "mise:\n  enabled: true\n  lockfile:\n    enabled: true\n    trusted_provenance: []\ncapabilities:\n  - name: sbom\n    recognizers:\n      - tool: syft\n        images: [\"anchore/syft*\"]\n",
			want: want{change: func(c *Config) {
				c.Mise.Enabled = true
				c.Mise.Lockfile.TrustedProvenance = &[]string{}
				c.Capabilities = []Capability{{Name: "sbom", Recognizers: []Recognizer{{Tool: "syft", Images: []string{"anchore/syft*"}}}}}
			}},
		},
		{name: "null keeps the default", yaml: "github:\n  container: ~\ngitlab: {}\n", want: want{change: func(*Config) {}}},
		{name: "string read as a boolean", yaml: "analyze:\n  sanity: \"true\"\n", want: want{change: func(c *Config) { c.Analyze.Sanity = true }}},
		{name: "unknown key", yaml: "github:\n  container:\n    enable: false\n", want: want{error: "invalid keys: enable"}},
		{name: "wrong type", yaml: "analyze:\n  sanity: \"yes\"\n", want: want{error: "analyze.sanity"}},
		{name: "unknown score stage", yaml: "analyze:\n  min_score:\n    statc: A\n", want: want{error: `min_score: unknown stage "statc" (want static, depth or sanity)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := decode(t, tt.yaml)
			if tt.want.error != "" {
				assert.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			want := Default()
			tt.want.change(want)
			assert.Equal(t, want, got)
		})
	}
}

func TestDecoderConfigKeepsHook(t *testing.T) {
	t.Parallel()
	var called bool
	c := &mapstructure.DecoderConfig{DecodeHook: func(from, _ reflect.Value) (any, error) {
		called = true
		return from.Interface(), nil
	}}
	DecoderConfig(c)
	var out struct {
		A string `json:"a"`
	}
	c.Result = &out
	dec, err := mapstructure.NewDecoder(c)
	require.NoError(t, err)
	require.NoError(t, dec.Decode(map[string]any{"a": "x"}))
	assert.True(t, called)
	assert.Equal(t, "x", out.A)
}

func TestReplaceList(t *testing.T) {
	t.Parallel()
	list := []string{"a", "b"}
	got, err := replaceList(reflect.ValueOf([]string{"c"}), reflect.ValueOf(&list).Elem())
	require.NoError(t, err)
	assert.Equal(t, []string{"c"}, got)
	assert.Nil(t, list)
}

func TestDecodeJSON(t *testing.T) {
	t.Parallel()
	type want struct {
		value any
		error string
	}
	var depth ResolveDepth
	var score *MinScore
	tests := []struct {
		name string
		from any
		to   reflect.Value
		want want
	}{
		{name: "union type", from: "max", to: reflect.ValueOf(&depth).Elem(), want: want{value: ResolveDepth{Max: true}}},
		{name: "pointer left to its element", from: "A", to: reflect.ValueOf(&score).Elem(), want: want{value: "A"}},
		{name: "other type", from: 1, to: reflect.ValueOf(new(int)).Elem(), want: want{value: 1}},
		{name: "not JSON", from: math.Inf(1), to: reflect.ValueOf(&depth).Elem(), want: want{error: "json: unsupported value: +Inf"}},
		{name: "rejected", from: "min", to: reflect.ValueOf(&depth).Elem(), want: want{error: `resolve_depth: "min" is neither a number nor "max"`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := decodeJSON(reflect.ValueOf(tt.from), tt.to)
			if tt.want.error != "" {
				assert.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.value, got)
		})
	}
}

func TestCheckMiseEnabled(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		settings map[string]any
		want     string
	}{
		{name: "no mise", settings: map[string]any{}},
		{name: "mise check with enabled", settings: map[string]any{"mise": map[string]any{"enabled": true, "tasks": map[string]any{"enabled": true}, "x": 1}}},
		{name: "mise without enabled", settings: map[string]any{"mise": map[string]any{"required": true}}, want: "mise: enabled is missing (want true or false)"},
		{
			name:     "mise check without enabled",
			settings: map[string]any{"mise": map[string]any{"enabled": true, "tasks": map[string]any{"required": []any{"lint"}}}},
			want:     "mise.tasks: enabled is missing (want true or false)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkMiseEnabled(tt.settings)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}
