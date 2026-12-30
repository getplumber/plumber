package config

import (
	"math"
	"reflect"
	"testing"

	"github.com/go-viper/mapstructure/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/config/control"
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
			yaml: "version: \"3.0\"\nanalyze:\n  min_score: 90\n",
			want: want{change: func(c *Config) { c.Analyze.MinScore = new(MinScore(90)) }},
		},
		{
			name: "min score of zero",
			yaml: "analyze:\n  min_score: 0\n",
			want: want{change: func(c *Config) { c.Analyze.MinScore = new(MinScore(0)) }},
		},
		{
			name: "check turned off, its other keys kept",
			yaml: "github:\n  workflow:\n    container:\n      forbidden_tags:\n        enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Workflow.Container.ForbiddenTags.Enabled = false }},
		},
		{
			name: "control turned off, its checks kept",
			yaml: "github:\n  workflow:\n    container:\n      enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Workflow.Container.Enabled = false }},
		},
		{
			name: "key in another case",
			yaml: "GitHub:\n  Workflow:\n    Container:\n      Enabled: false\n",
			want: want{change: func(c *Config) { c.Github.Workflow.Container.Enabled = false }},
		},
		{
			name: "list replaced",
			yaml: "gitlab:\n  ci:\n    image:\n      forbidden_tags:\n        tags: [edge]\n",
			want: want{change: func(c *Config) { c.Gitlab.CI.Image.ForbiddenTags.Tags = []string{"edge"} }},
		},
		{
			name: "list of objects replaced",
			yaml: "github:\n  workflow:\n    runners:\n      authorized_runners: {authorized_runners: [{group: g}]}\n",
			want: want{change: func(c *Config) {
				c.Github.Workflow.Runners.AuthorizedRunners.AuthorizedRunners = []control.AuthorizedRunner{{Group: "g"}}
			}},
		},
		{
			name: "check off by default turned on",
			yaml: "gitlab:\n  project:\n    merge_request:\n      approval_coverage:\n        enabled: true\n",
			want: want{change: func(c *Config) { c.Gitlab.Project.MergeRequest.ApprovalCoverage.Enabled = true }},
		},
		{
			name: "mise and capabilities",
			yaml: "mise:\n  enabled: true\n  lockfile:\n    provenance:\n      trusted: []\ncapabilities:\n  - name: sbom\n    recognizers:\n      - tool: syft\n        images: [\"anchore/syft*\"]\n",
			want: want{change: func(c *Config) {
				c.Mise.Enabled = true
				c.Mise.Lockfile.Provenance.Trusted = []string{}
				c.Capabilities = []Capability{{Name: "sbom", Recognizers: []Recognizer{{Tool: "syft", Images: []string{"anchore/syft*"}}}}}
			}},
		},
		{name: "null keeps the default", yaml: "github:\n  workflow:\n    container: ~\ngitlab: {}\n", want: want{change: func(*Config) {}}},
		{name: "resolve depth is unknown", yaml: "analyze:\n  resolve_depth: max\n", want: want{error: "resolve_depth"}},
		{name: "list for a min score", yaml: "analyze:\n  min_score: [90]\n", want: want{error: "min_score"}},
		{name: "empty string for a boolean", yaml: "github:\n  workflow:\n    container:\n      enabled: \"\"\n", want: want{error: "github.workflow.container.enabled"}},
		{name: "number for a boolean", yaml: "github:\n  workflow:\n    container:\n      enabled: 0\n", want: want{error: "github.workflow.container.enabled"}},
		{name: "string for a list", yaml: "gitlab:\n  ci:\n    image:\n      forbidden_tags:\n        tags: a,b\n", want: want{error: "tags"}},
		{name: "unknown key", yaml: "github:\n  workflow:\n    container:\n      enable: false\n", want: want{error: "invalid keys: enable"}},
		{name: "wrong type", yaml: "analyze:\n  min_score: true\n", want: want{error: "want a number from 0 to 100, or a letter from A to E"}},
		{name: "score per stage", yaml: "analyze:\n  min_score:\n    static: 90\n", want: want{error: "want a number from 0 to 100, or a letter from A to E"}},
		{name: "grade", yaml: "analyze:\n  min_score: B\n", want: want{change: func(c *Config) { c.Analyze.MinScore = new(MinScore(71)) }}},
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
		{name: "passed as JSON", value: "90"},
		{name: "not JSON", value: math.Inf(1), want: "json: unsupported value: +Inf"},
		{name: "rejected", value: "Z", want: `"Z" is not a number from 0 to 100, or a letter from A to E`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got MinScore
			err := unmarshalMapstructure(tt.value, &got)
			if tt.want != "" {
				assert.EqualError(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, MinScore(90), got)
		})
	}
}
