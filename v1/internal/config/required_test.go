package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigValidateRequired(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{name: "nothing required, and the checks off"},
		{name: "an expression", yaml: "gitlab: {ci: {include: {required_components: {required: a AND b}}}}\n"},
		{name: "checks on", yaml: "github: {workflow: {uses: {required_actions: {enabled: true, required: acme/lint}}}}\nmise: {tasks: {required_tasks: {enabled: true, required: [lint]}}}\n"},
		{name: "a component with its version", yaml: "gitlab: {ci: {include: {required_components: {required: gitlab.com/c/sast@1}}}}\n"},
		{
			name: "no required action",
			yaml: "github: {workflow: {uses: {required_actions: {enabled: true}}}}\n",
			want: "github.workflow.uses.required_actions: the check is on and requires nothing: set required or required_groups",
		},
		{
			name: "no required component",
			yaml: "gitlab: {ci: {include: {required_components: {enabled: true, required_groups: []}}}}\n",
			want: "gitlab.ci.include.required_components: the check is on and requires nothing: set required or required_groups",
		},
		{
			name: "no required template",
			yaml: "gitlab: {ci: {include: {required_templates: {enabled: true, required: \" \"}}}}\n",
			want: "gitlab.ci.include.required_templates: the check is on and requires nothing: set required or required_groups",
		},
		{
			name: "no required task",
			yaml: "mise: {tasks: {required_tasks: {enabled: true}}}\n",
			want: "mise.tasks.required_tasks: the check is on and requires nothing: set required",
		},
		{
			name: "an empty group",
			yaml: "github: {workflow: {uses: {required_actions: {required_groups: [[a], []]}}}}\n",
			want: "github.workflow.uses.required_actions: required_groups[1] is empty",
		},
		{
			name: "a required action with a version",
			yaml: "github: {workflow: {uses: {required_actions: {required_groups: [[acme/lint, acme/scan@v1]]}}}}\n",
			want: `github.workflow.uses.required_actions: "acme/scan@v1" has a version, and any version counts: write "acme/scan"`,
		},
		{
			name: "an expression with a version",
			yaml: "github: {workflow: {uses: {required_actions: {required: acme/lint@v1}}}}\n",
			want: `github.workflow.uses.required_actions: "acme/lint@v1" has a version, and any version counts: write "acme/lint"`,
		},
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
