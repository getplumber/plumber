//go:build cli

package local

import "testing"

func TestConfig(t *testing.T) {
	t.Parallel()
	const (
		overlay = "overlay.plumber.yaml"
		warning = "warning.plumber.yaml"
		legacy  = "legacy.plumber.yaml"
		invalid = "invalid.plumber.yaml"
		pattern = "invalid-pattern.plumber.yaml"
		nothing = "required-nothing.plumber.yaml"
		v0      = "v0.plumber.yaml"
		v0Top   = "v0-top.plumber.yaml"
	)
	tests := []cliCase{
		{name: "config", args: []string{"config"}},

		{name: "config-generate", args: []string{"config", "generate"}, outputFiles: []string{".plumber.yaml"}},
		{
			name:  "config-generate-exists",
			args:  []string{"config", "generate"},
			setup: [][]string{{"config", "generate"}},
		},
		{
			name:  "config-generate-force",
			args:  []string{"config", "generate", "--force", "--output", "custom.yaml"},
			setup: [][]string{{"config", "generate", "-o", "custom.yaml"}},
		},
		{
			name:  "config-generate-force-short",
			args:  []string{"config", "generate", "-f"},
			setup: [][]string{{"config", "generate"}},
		},
		{
			name:        "config-generate-providers",
			args:        []string{"config", "generate", "--providers", "mise", "-o", "mise.yaml"},
			outputFiles: []string{"mise.yaml"},
		},
		{name: "config-generate-stdout", args: []string{"config", "generate", "--providers", "mise", "-o", "-"}},
		{name: "config-generate-providers-unknown", args: []string{"config", "generate", "--providers", "bitbucket"}},

		{
			name:   "config-migrate",
			args:   []string{"config", "migrate", "-c", v0},
			inputs: []string{v0},
		},
		{
			name:   "config-migrate-top-level",
			args:   []string{"config", "migrate", "-c", v0Top},
			inputs: []string{v0Top},
		},
		{
			name:        "config-migrate-output",
			args:        []string{"config", "migrate", "-c", v0, "--output", "migrated.yaml"},
			inputs:      []string{v0},
			outputFiles: []string{"migrated.yaml"},
		},
		{
			name:   "config-migrate-exists",
			args:   []string{"config", "migrate", "-c", v0, "-o", "migrated.yaml"},
			inputs: []string{v0},
			setup:  [][]string{{"config", "generate", "-o", "migrated.yaml"}},
		},
		{
			name:        "config-migrate-force",
			args:        []string{"config", "migrate", "-c", v0, "-o", "migrated.yaml", "--force"},
			inputs:      []string{v0},
			setup:       [][]string{{"config", "generate", "-o", "migrated.yaml"}},
			outputFiles: []string{"migrated.yaml"},
		},
		{
			name:   "config-migrate-up-to-date",
			args:   []string{"config", "migrate", "-c", overlay},
			inputs: []string{overlay},
		},
		{
			name:   "config-migrate-unknown",
			args:   []string{"config", "migrate", "-c", legacy},
			inputs: []string{legacy},
		},
		{name: "config-migrate-missing", args: []string{"config", "migrate", "-c", "missing.yaml"}},

		{name: "config-validate-ok", args: []string{"config", "validate", "-c", overlay}, inputs: []string{overlay}},
		{
			name:   "config-validate-warning",
			args:   []string{"config", "validate", "--config", warning},
			inputs: []string{warning},
		},
		{
			name:   "config-validate-fail-warnings",
			args:   []string{"config", "validate", "-c", warning, "--fail-warnings"},
			inputs: []string{warning},
		},
		{name: "config-validate-legacy", args: []string{"config", "validate", "-c", legacy}, inputs: []string{legacy}},
		{
			name:   "config-validate-invalid-yaml",
			args:   []string{"config", "validate", "-c", invalid},
			inputs: []string{invalid},
		},
		{
			name:   "config-validate-invalid-pattern",
			args:   []string{"config", "validate", "-c", pattern},
			inputs: []string{pattern},
		},
		{
			name:   "config-validate-required-nothing",
			args:   []string{"config", "validate", "-c", nothing},
			inputs: []string{nothing},
		},
		{name: "config-validate-missing", args: []string{"config", "validate", "-c", "missing.yaml"}},

		{name: "config-diff", args: []string{"config", "diff", "-c", overlay}, inputs: []string{overlay}},
		{
			name:   "config-diff-no-color",
			args:   []string{"config", "diff", "--config", overlay, "--no-color"},
			inputs: []string{overlay},
		},
	}
	runCases(t, tests)
}
