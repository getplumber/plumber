package config

import (
	"math"
	"reflect"
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/pkg/config/github"
)

func parseYAML(t *testing.T, src string) map[string]any {
	t.Helper()
	var settings map[string]any
	require.NoError(t, yaml.Unmarshal([]byte(src), &settings))
	return settings
}

func decode(t *testing.T, src string) (*Config, error) {
	t.Helper()
	got := Default()
	c := &mapstructure.DecoderConfig{Result: got}
	DecoderConfig(c)
	dec, err := mapstructure.NewDecoder(c)
	require.NoError(t, err)
	return got, dec.Decode(parseYAML(t, src))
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
		{name: "string for a boolean", yaml: "analyze:\n  sanity: \"true\"\n", want: want{error: "analyze.sanity"}},
		{name: "empty string for a boolean", yaml: "github:\n  container:\n    enabled: \"\"\n", want: want{error: "github.container.enabled"}},
		{name: "number for a boolean", yaml: "github:\n  container:\n    enabled: 0\n", want: want{error: "github.container.enabled"}},
		{name: "string for a list", yaml: "gitlab:\n  container:\n    forbidden_tags:\n      tags: a,b\n", want: want{error: "tags"}},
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

func TestReplaceList(t *testing.T) {
	t.Parallel()
	list := []string{"a", "b"}
	got, err := replaceList(reflect.ValueOf([]string{"c"}), reflect.ValueOf(&list).Elem())
	require.NoError(t, err)
	assert.Equal(t, []string{"c"}, got)
	assert.Nil(t, list)
}

func TestUnmarshalMapstructure(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value any
		want  string
	}{
		{name: "passed as JSON", value: "max"},
		{name: "not JSON", value: math.Inf(1), want: "json: unsupported value: +Inf"},
		{name: "rejected", value: "min", want: `resolve_depth: "min" is neither a number nor "max"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got ResolveDepth
			err := unmarshalMapstructure(tt.value, &got)
			if tt.want != "" {
				assert.EqualError(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, ResolveDepth{Max: true}, got)
		})
	}
}
