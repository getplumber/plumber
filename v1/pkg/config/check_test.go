package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func inFile(settings map[string]any) func(key string) bool {
	return func(key string) bool {
		var value any = settings
		for part := range strings.SplitSeq(key, ".") {
			section, ok := value.(map[string]any)
			if !ok {
				return false
			}
			if value, ok = section[part]; !ok {
				return false
			}
		}
		return true
	}
}

func TestCheck(t *testing.T) {
	t.Parallel()
	const v0 = `this is a v0 configuration: run "plumber config migrate" to rewrite it`
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "v1 settings", yaml: "version: \"3.0\"\ngithub:\n  container:\n    enabled: false\n"},
		{name: "only the version", yaml: "version: \"3.0\"\n"},
		{name: "no settings", want: `version is missing (want "3.0")`},
		{name: "version as a number", yaml: "version: 3.0\n", want: `version must be a string: write version: "3.0", in quotes`},
		{name: "version as a boolean", yaml: "version: true\n", want: `version must be a string`},
		{name: "unsupported version", yaml: "version: \"4.0\"\n", want: `unsupported version "4.0" (want "3.0")`},
		{name: "v0 version 2.0", yaml: "version: \"2.0\"\n", want: v0},
		{name: "v0 version 1.0", yaml: "version: \"1.0\"\n", want: v0},
		{name: "v0 version as a float", yaml: "version: 2.0\n", want: v0},
		{name: "v0 version as an int", yaml: "version: 1\n", want: v0},
		{name: "top-level controls", yaml: "version: \"3.0\"\ncontrols:\n  a: true\n", want: v0},
		{name: "empty top-level controls", yaml: "version: \"3.0\"\ncontrols: {}\n", want: v0},
		{name: "engine", yaml: "version: \"3.0\"\nengine: x\n", want: v0},
		{name: "github controls", yaml: "github:\n  controls:\n    a: true\n", want: v0},
		{name: "gitlab controls", yaml: "version: \"3.0\"\ngitlab:\n  controls: {}\n", want: v0},
		{name: "key in another case", yaml: "version: \"3.0\"\nGitHub: {}\n", want: `key "GitHub" must be snake_case: write "github"`},
		{name: "key with a dash", yaml: "version: \"3.0\"\ngithub:\n  container:\n    forbidden-tags: {enabled: true}\n", want: `key "github.container.forbidden-tags" must be snake_case: write "forbidden_tags"`},
		{
			name: "unknown key",
			yaml: "version: \"3.0\"\ngithub:\n  container:\n    not_a_real_option: true\n",
			want: `unknown key "github.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`,
		},
		{name: "mise without enabled", yaml: "version: \"3.0\"\nmise:\n  required: true\n", want: "mise: enabled is missing (want true or false)"},
		{
			name: "required expression that isn't valid",
			yaml: "version: \"3.0\"\ngitlab:\n  pipeline:\n    required_templates:\n      required: a OR\n",
			want: `gitlab.pipeline.required_templates: required "a OR": unexpected end`,
		},
		{
			name: "required and required_groups",
			yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    required_actions:\n      required: a\n      required_groups: [[b]]\n",
			want: "github.workflow.required_actions: required and required_groups are both set: keep one",
		},
		{name: "required expression", yaml: "version: \"3.0\"\ngitlab:\n  pipeline:\n    required_components:\n      required: a AND b\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := parseYAML(t, tt.yaml)
			err := Check(settings, inFile(settings))
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want)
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
