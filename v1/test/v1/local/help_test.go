//go:build cli

package local

import "testing"

func TestHelpFlag(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "help-flag", args: []string{"--help"}},
		{name: "help-flag-analyze", args: []string{"analyze", "--help"}},
		{name: "help-flag-help", args: []string{"help", "--help"}},
		{name: "help-flag-version", args: []string{"version", "--help"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
