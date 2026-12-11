//go:build cli

package local

import "testing"

func TestAnalyze(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "analyze-no-provider", args: []string{"analyze"}},
		{name: "analyze-bad-target", args: []string{"analyze", "notaurl::x"}},
		{name: "analyze-github-no-token", args: []string{"analyze", "github.com/a/b"}},
		{name: "analyze-gitlab-no-token", args: []string{"analyze", "gitlab.com/a/b"}},
		{name: "analyze-unknown-control", args: []string{"analyze", "github.com/a/b", "--controls", "bogusControl"}},
		{name: "analyze-check-as-control", args: []string{"analyze", "github.com/a/b", "--controls", "container.forbidden_tags"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
