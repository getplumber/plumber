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
		{name: "config-generate-providers-unknown", args: []string{"config", "generate", "--providers", "bitbucket"}},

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
		{name: "config-validate-missing", args: []string{"config", "validate", "-c", "missing.yaml"}},

		{name: "config-diff", args: []string{"config", "diff", "-c", overlay}, inputs: []string{overlay}},
		{
			name:   "config-diff-no-color",
			args:   []string{"config", "diff", "--config", overlay, "--no-color"},
			inputs: []string{overlay},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
