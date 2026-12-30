package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
		{name: "v1 settings", yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    container:\n      enabled: false\n"},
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
		{name: "key with a dash", yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    container:\n      forbidden-tags: {enabled: true}\n", want: `key "github.workflow.container.forbidden-tags" must be snake_case: write "forbidden_tags"`},
		{
			name: "unknown key",
			yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    container:\n      not_a_real_option: true\n",
			want: `unknown key "github.workflow.container.not_a_real_option" (valid keys here: enabled, forbidden_tags)`,
		},
		{name: "mise without enabled", yaml: "version: \"3.0\"\nmise:\n  exempt_paths: []\n", want: "mise: enabled is missing (want true or false)"},
		{
			name: "required expression that isn't valid",
			yaml: "version: \"3.0\"\ngitlab:\n  ci:\n    include:\n      required_templates:\n        required: a OR\n",
			want: `gitlab.ci.include.required_templates: required "a OR": unexpected end`,
		},
		{
			name: "required and required_groups",
			yaml: "version: \"3.0\"\ngithub:\n  workflow:\n    uses:\n      required_actions:\n        required: a\n        required_groups: [[b]]\n",
			want: "github.workflow.uses.required_actions: required and required_groups are both set: keep one",
		},
		{name: "required expression", yaml: "version: \"3.0\"\ngitlab:\n  ci:\n    include:\n      required_components:\n        required: a AND b\n"},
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

func TestCheckMiseGlobs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		key      string
		patterns []any
		want     string
	}{
		{name: "none", key: "exempt_paths"},
		{name: "valid", key: "exempt_paths", patterns: []any{"examples/**", "a/{b,c}/*"}},
		{name: "invalid", key: "exempt_paths", patterns: []any{1, "examples/**", "[a"}, want: `mise.exempt_paths: pattern "[a" isn't a valid glob: `},
		{name: "invalid package", key: "exempt_packages", patterns: []any{"[a"}, want: "mise.exempt_packages: "},
		{name: "invalid backend", key: "required", patterns: []any{"[a"}, want: "mise.lockfile.provenance.required: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := checkMiseGlobs(map[string]any{"mise": map[string]any{tt.key: tt.patterns, "lockfile": map[string]any{"provenance": map[string]any{tt.key: tt.patterns}}}})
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
		{name: "with enabled, whatever its controls say", settings: map[string]any{"mise": map[string]any{"enabled": true, "tasks": map[string]any{}, "x": 1}}},
		{name: "mise without enabled", settings: map[string]any{"mise": map[string]any{"tasks": map[string]any{"enabled": true}}}, want: "mise: enabled is missing (want true or false)"},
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

func TestCheckChoices(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "nothing set", yaml: "gitlab: {}\n"},
		{name: "a known merge method", yaml: "gitlab:\n  project:\n    merge_request:\n      merge_settings:\n        merge_method: ff\n"},
		{name: "a null value asserts nothing", yaml: "gitlab:\n  project:\n    merge_request:\n      merge_settings:\n        merge_method: null\n"},
		{
			name: "an unknown merge method",
			yaml: "gitlab:\n  project:\n    merge_request:\n      merge_settings:\n        merge_method: fast-forward\n",
			want: `gitlab.project.merge_request.merge_settings.merge_method: unknown value "fast-forward" (want one of merge, ff, rebase_merge)`,
		},
		{
			name: "an unknown squash option",
			yaml: "gitlab:\n  project:\n    merge_request:\n      merge_settings:\n        squash_option: sometimes\n",
			want: `gitlab.project.merge_request.merge_settings.squash_option: unknown value "sometimes" (want one of never, always, default_on, default_off)`,
		},
		{
			name: "an unknown behavior",
			yaml: "gitlab:\n  project:\n    merge_request:\n      approval_settings:\n        behavior_when_commit_is_added: keep-approvals\n",
			want: `gitlab.project.merge_request.approval_settings.behavior_when_commit_is_added: unknown value "keep-approvals" (want one of keep_approvals, remove_approvals_by_code_owners, remove_all_approvals)`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := parseYAML(t, tt.yaml)
			require.NoError(t, checkKeys(settings))
			err := checkChoices(settings)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestCheckMemberQuota(t *testing.T) {
	t.Parallel()
	const quota = "gitlab:\n  project:\n    members:\n      quota: "
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "nothing set", yaml: "gitlab: {}\n"},
		{name: "one bound", yaml: quota + "{owner_max: 3}\n"},
		{name: "equal bounds, and zero", yaml: quota + "{owner_min: 2, owner_max: 2, developer_max: 0}\n"},
		{name: "a null bound asserts nothing", yaml: quota + "{owner_min: 2, owner_max: null}\n"},
		{name: "a negative minimum", yaml: quota + "{total_min: -1}\n", want: "gitlab.project.members.quota.total_min: must be at least 0 (got -1)"},
		{name: "a negative maximum", yaml: quota + "{developer_max: -2}\n", want: "gitlab.project.members.quota.developer_max: must be at least 0 (got -2)"},
		{name: "a minimum above the maximum", yaml: quota + "{maintainer_min: 5, maintainer_max: 2}\n", want: "gitlab.project.members.quota: maintainer_min (5) exceeds maintainer_max (2)"},
		{name: "a bound that isn't a whole number", yaml: quota + "{owner_max: 1.5}\n", want: "gitlab.project.members.quota: the value has the wrong shape"},
		{name: "not a block", yaml: quota + "[1]\n", want: "gitlab.project.members.quota: the value has the wrong shape"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := parseYAML(t, tt.yaml)
			require.NoError(t, checkKeys(settings))
			err := checkMemberQuota(settings)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestIsCurrentVersion(t *testing.T) {
	t.Parallel()
	type want struct {
		current bool
		errText string
	}
	tests := []struct {
		name    string
		version any
		want    want
	}{
		{name: "missing", version: nil},
		{name: "v0 string", version: "2.0"},
		{name: "v0 int", version: 1},
		{name: "empty", version: ""},
		{name: "v1", version: "3.0", want: want{current: true}},
		{name: "unsupported", version: "4.0", want: want{errText: `unsupported version "4.0" (want "3.0")`}},
		{name: "float", version: 3.0, want: want{errText: `version must be a string: write version: "3.0", in quotes`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			current, err := IsCurrentVersion(tt.version)
			if tt.want.errText != "" {
				require.EqualError(t, err, tt.want.errText)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{current: current})
		})
	}
}
