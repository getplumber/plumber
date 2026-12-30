package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/config/mise"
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

func TestValidateFile(t *testing.T) {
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			settings := parseYAML(t, tt.yaml)
			err := ValidateFile(settings, inFile(settings))
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestConfigValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "the default"},
		{name: "an invalid mise glob", yaml: "mise: {exempt_packages: [\"[a\"]}\n", want: `mise.exempt_packages: pattern "[a" isn't a valid glob`},
		{name: "an invalid required expression", yaml: "github: {workflow: {uses: {required_actions: {required: a OR}}}}\n", want: "github.workflow.uses.required_actions: "},
		{name: "an unknown value", yaml: "gitlab: {project: {merge_request: {merge_settings: {merge_method: x}}}}\n", want: "gitlab.project.merge_request.merge_settings.merge_method: "},
		{name: "a negative quota", yaml: "gitlab: {project: {members: {quota: {total_min: -1}}}}\n", want: "gitlab.project.members.quota.total_min: "},
		{name: "an invalid capability", yaml: "capabilities: [{name: A}]\n", want: `capabilities: "A": `},
		{name: "invalid runners", yaml: "gitlab: {ci: {runners: {authorized_runners: {enabled: true}}}}\n", want: "gitlab.ci.runners.authorized_runners: "},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			err = cfg.Validate()
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.want)
		})
	}
}

func TestValidateMiseGlobs(t *testing.T) {
	t.Parallel()
	bad := []string{"examples/**", "[a"}
	tests := []struct {
		key    string
		change func(m *mise.Mise)
	}{
		{key: "mise.exempt_paths", change: func(m *mise.Mise) { m.ExemptPaths = bad }},
		{key: "mise.exempt_packages", change: func(m *mise.Mise) { m.ExemptPackages = bad }},
		{key: "mise.lockfile.provenance.required", change: func(m *mise.Mise) { m.Lockfile.Provenance.Required = bad }},
		{key: "mise.versions.forbidden_versions.versions", change: func(m *mise.Mise) { m.Versions.ForbiddenVersions.Versions = bad }},
		{key: "mise.sources.tools.trusted", change: func(m *mise.Mise) { m.Sources.Tools.Trusted = bad }},
		{key: "mise.sources.registries.trusted", change: func(m *mise.Mise) { m.Sources.Registries.Trusted = bad }},
		{key: "mise.sources.replacements.trusted", change: func(m *mise.Mise) { m.Sources.Replacements.Trusted = bad }},
		{key: "mise.sources.options.trusted", change: func(m *mise.Mise) { m.Sources.Options.Trusted = bad }},
		{key: "mise.tasks.required_tasks.required", change: func(m *mise.Mise) { m.Tasks.RequiredTasks.Required = bad }},
	}
	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			t.Parallel()
			m := mise.Default()
			require.NoError(t, validateMiseGlobs(m))
			tt.change(m)
			assert.ErrorContains(t, validateMiseGlobs(m), tt.key+`: pattern "[a" isn't a valid glob: `)
		})
	}
}

func TestConfigValidateRequired(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "nothing required"},
		{name: "an expression", yaml: "gitlab: {ci: {include: {required_components: {required: a AND b}}}}\n"},
		{
			name: "an expression that isn't valid",
			yaml: "gitlab: {ci: {include: {required_templates: {required: a OR}}}}\n",
			want: `gitlab.ci.include.required_templates: required "a OR": unexpected end`,
		},
		{
			name: "an expression that isn't valid for the components",
			yaml: "gitlab: {ci: {include: {required_components: {required: OR}}}}\n",
			want: `gitlab.ci.include.required_components: required "OR": unexpected "OR"`,
		},
		{
			name: "required and required_groups",
			yaml: "github: {workflow: {uses: {required_actions: {required: a, required_groups: [[b]]}}}}\n",
			want: "github.workflow.uses.required_actions: required and required_groups are both set: keep one",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			err = cfg.validateRequired()
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestValidateMiseEnabled(t *testing.T) {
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
			err := validateMiseEnabled(tt.settings)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestValidateChoices(t *testing.T) {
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
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			err = validateChoices(&cfg.Gitlab.Project.MergeRequest)
			if tt.want == "" {
				assert.NoError(t, err)
				return
			}
			assert.EqualError(t, err, tt.want)
		})
	}
}

func TestValidateMemberQuota(t *testing.T) {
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := decodeYAML(t, tt.yaml)
			require.NoError(t, err)
			err = validateMemberQuota(&cfg.Gitlab.Project.Members.Quota)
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
