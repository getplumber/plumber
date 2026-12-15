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
		{name: "analyze-bad-min-score", args: []string{"analyze", "github.com/a/b", "--min-score", "Z"}},
		{name: "analyze-min-score-bad-stage", args: []string{"analyze", "github.com/a/b", "--min-score", "sanity=A"}},
		{name: "analyze-depth-gate-at-depth-0", args: []string{"analyze", "github.com/a/b", "--min-score", "depth=C"}},
		{name: "analyze-bad-resolve-depth", args: []string{"analyze", "github.com/a/b", "--resolve-depth", "deep"}},
		{
			name: "analyze-min-score-from-env",
			args: []string{"analyze", "github.com/a/b"},
			env:  []string{"PLUMBER_ANALYZE_MIN_SCORE=Z"},
		},
		{
			name:   "analyze-min-score-from-config",
			args:   []string{"analyze", "github.com/a/b", "-c", "min-score.plumber.yaml"},
			inputs: []string{"min-score.plumber.yaml"},
		},
		{name: "analyze-unknown-skip-control", args: []string{"analyze", "github.com/a/b", "--skip-controls", "bogusControl"}},
		{
			name: "analyze-controls-and-skip-controls",
			args: []string{"analyze", "github.com/a/b", "--controls", "container", "--skip-controls", "container"},
		},
		{name: "analyze-bad-threshold", args: []string{"analyze", "github.com/a/b", "--threshold", "150"}},
		{name: "analyze-bad-provider", args: []string{"analyze", "--provider", "bogus", "code.corp.io/a/b"}},
		{name: "analyze-unknown-host", args: []string{"analyze", "code.corp.io/a/b"}},
		{
			name: "analyze-provider-from-env",
			args: []string{"analyze", "code.corp.io/a/b"},
			env:  []string{"PLUMBER_ANALYZE_PROVIDER=gitlab"},
		},
		{name: "analyze-self-hosted-gitlab-no-token", args: []string{"analyze", "gitlab.example.com/a/b"}},
		{
			name:   "analyze-config-off",
			args:   []string{"analyze", "github.com/a/b", "-c", "overlay.plumber.yaml", "--controls", "container"},
			inputs: []string{"overlay.plumber.yaml"},
		},
		{
			name:   "analyze-config-v0",
			args:   []string{"analyze", "github.com/a/b", "-c", "legacy.plumber.yaml"},
			inputs: []string{"legacy.plumber.yaml"},
		},
		{name: "analyze-config-found", args: []string{"analyze", "github.com/a/b"}, inputs: []string{".plumber.yaml"}},
		{name: "analyze-no-config", args: []string{"analyze", "github.com/a/b", "--no-config"}, inputs: []string{".plumber.yaml"}},
		{
			name:   "analyze-config-and-no-config",
			args:   []string{"analyze", "github.com/a/b", "-c", "overlay.plumber.yaml", "--no-config"},
			inputs: []string{"overlay.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
