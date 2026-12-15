//go:build cli

package local

import "testing"

func TestRoot(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "help", args: []string{"help"}},
		{name: "log-level-debug", args: []string{"version", "--short", "--log-level", "debug"}},
		{name: "log-level-unknown", args: []string{"version", "--short", "--log-level", "bogus"}},
		{name: "unknown-command", args: []string{"bogus"}},
		{name: "unknown-flag", args: []string{"analyze", "github", "--nope"}},
		{name: "version", args: []string{"version"}},
		{name: "version-flag-unsupported", args: []string{"--version"}},
		{name: "version-json", args: []string{"version", "--json"}},
		{name: "version-short", args: []string{"version", "--short"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
