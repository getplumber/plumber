package config

import (
	"math"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readSettings(t *testing.T, src string) map[string]any {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(src)))
	return v.AllSettings()
}

func TestDecode(t *testing.T) {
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
			name: "list replaced",
			yaml: "gitlab:\n  container:\n    forbidden_tags:\n      tags: [edge]\n",
			want: want{change: func(c *Config) { c.Gitlab.Container.ForbiddenTags.Tags = []string{"edge"} }},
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
		{
			name: "mise check with enabled",
			yaml: "mise:\n  enabled: true\n  tasks:\n    enabled: true\n    required: [lint]\n",
			want: want{change: func(c *Config) {
				c.Mise.Enabled = true
				c.Mise.Tasks.Enabled = true
				c.Mise.Tasks.Required = []string{"lint"}
			}},
		},
		{
			name: "mise without enabled",
			yaml: "mise:\n  required: true\n",
			want: want{error: "decode the configuration: mise: enabled is missing (want true or false)"},
		},
		{
			name: "mise check without enabled",
			yaml: "mise:\n  enabled: true\n  tasks:\n    required: [lint]\n",
			want: want{error: "decode the configuration: mise.tasks: enabled is missing (want true or false)"},
		},
		{name: "unknown top-level key", yaml: "engine: {a: 1}\n", want: want{error: `decode the configuration: json: unknown field "engine"`}},
		{name: "extends", yaml: "extends: plumber:default\n", want: want{error: `decode the configuration: json: unknown field "extends"`}},
		{name: "v0 controls", yaml: "github:\n  controls:\n    a: {enabled: true}\n", want: want{error: `decode the configuration: json: unknown field "controls"`}},
		{
			name: "unknown key in a control",
			yaml: "github:\n  container:\n    forbidden_tags:\n      enable: false\n",
			want: want{error: `decode the configuration: json: unknown field "enable"`},
		},
		{
			name: "wrong type",
			yaml: "analyze:\n  sanity: \"yes\"\n",
			want: want{error: "decode the configuration: json: cannot unmarshal string into Go struct field "},
		},
		{name: "unknown score stage", yaml: "analyze:\n  min_score:\n    statc: A\n", want: want{error: `decode the configuration: min_score: unknown stage "statc" (want static, depth or sanity)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Default()
			err := Decode(readSettings(t, tt.yaml), got)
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

func TestDecodeEmpty(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		settings map[string]any
	}{
		{name: "no settings"},
		{name: "provider", settings: map[string]any{"github": nil, "gitlab": map[string]any{}}},
		{name: "control", settings: map[string]any{"github": map[string]any{"container": nil}}},
		{name: "check", settings: map[string]any{"github": map[string]any{"container": map[string]any{"forbidden_tags": nil}}}},
		{name: "list", settings: map[string]any{"gitlab": map[string]any{"container": map[string]any{"forbidden_tags": map[string]any{"tags": nil}}}}},
		{name: "mise check", settings: map[string]any{"mise": map[string]any{"tasks": nil}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Default()
			require.NoError(t, Decode(tt.settings, got))
			assert.Equal(t, Default(), got)
		})
	}
}

func TestDecodeTwice(t *testing.T) {
	t.Parallel()
	capability := func(name string, recognizer map[string]any) map[string]any {
		return map[string]any{"capabilities": []any{map[string]any{"name": name, "recognizers": []any{recognizer}}}}
	}
	got := Default()
	require.NoError(t, Decode(capability("sbom", map[string]any{"tool": "syft", "images": []any{"anchore/syft*"}}), got))
	require.NoError(t, Decode(capability("scan", map[string]any{"commands": []any{"trivy *"}}), got))
	require.NoError(t, Decode(map[string]any{"version": "3.0"}, got))
	assert.Equal(t, []Capability{{Name: "scan", Recognizers: []Recognizer{{Commands: []string{"trivy *"}}}}}, got.Capabilities)
}

func TestDecodeNotJSON(t *testing.T) {
	t.Parallel()
	err := Decode(map[string]any{"version": math.Inf(1)}, &Config{})
	assert.EqualError(t, err, "decode the configuration: json: unsupported value: +Inf")
}
