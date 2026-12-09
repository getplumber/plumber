package config

import (
	"math"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDecode reads each file through viper, as a command does.
func TestDecode(t *testing.T) {
	t.Parallel()
	type want struct {
		change func(c *Config) // what the file changes in Default
		error  string          // a part of the message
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
			name: "control turned off, its other keys kept",
			yaml: "github:\n  container:\n    image_must_not_use_forbidden_tags:\n      enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Container.ImageMustNotUseForbiddenTags.Enabled = false }},
		},
		{
			name: "list replaced",
			yaml: "gitlab:\n  container:\n    image_must_not_use_forbidden_tags:\n      tags: [edge]\n",
			want: want{change: func(c *Config) { c.Gitlab.Container.ImageMustNotUseForbiddenTags.Tags = []string{"edge"} }},
		},
		{
			name: "mise and capabilities",
			yaml: "mise:\n  enabled: true\n  lockfile:\n    trusted_provenance: []\ncapabilities:\n  - name: sbom\n    recognizers:\n      - tool: syft\n        images: [\"anchore/syft*\"]\n",
			want: want{change: func(c *Config) {
				c.Mise.Enabled = true
				c.Mise.Lockfile.TrustedProvenance = &[]string{}
				c.Capabilities = []Capability{{Name: "sbom", Recognizers: []Recognizer{{Tool: "syft", Images: []string{"anchore/syft*"}}}}}
			}},
		},
		{name: "unknown top-level key", yaml: "engine: {a: 1}\n", want: want{error: `decode the configuration: json: unknown field "engine"`}},
		{name: "v0 controls", yaml: "github:\n  controls:\n    a: {enabled: true}\n", want: want{error: `decode the configuration: json: unknown field "controls"`}},
		{
			name: "unknown key in a control",
			yaml: "github:\n  container:\n    image_must_not_use_forbidden_tags:\n      enable: false\n",
			want: want{error: `decode the configuration: json: unknown field "enable"`},
		},
		{
			name: "wrong type",
			yaml: "analyze:\n  sanity: \"yes\"\n",
			want: want{error: "decode the configuration: json: cannot unmarshal string into Go struct field "}, // the field's name depends on the Go version
		},
		{name: "unknown score stage", yaml: "analyze:\n  min_score:\n    statc: A\n", want: want{error: `decode the configuration: min_score: unknown stage "statc" (want static, depth or sanity)`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			v := viper.New()
			v.SetConfigType("yaml")
			require.NoError(t, v.ReadConfig(strings.NewReader(tt.yaml)))
			got := Default()
			err := Decode(v.AllSettings(), got)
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

func TestDecodeNotJSON(t *testing.T) {
	t.Parallel()
	err := Decode(map[string]any{"version": math.Inf(1)}, &Config{})
	assert.EqualError(t, err, "decode the configuration: json: unsupported value: +Inf")
}
