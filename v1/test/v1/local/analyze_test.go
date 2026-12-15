//go:build cli

package local

import "testing"

func TestAnalyze(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "analyze-no-provider", args: []string{"analyze"}},
		{name: "analyze-bad-target", args: []string{"analyze", "github", "notaurl::x"}},
		{name: "analyze-github-no-token", args: []string{"analyze", "github", "a/b"}},
		{name: "analyze-gitlab-no-token", args: []string{"analyze", "gitlab", "a/b"}},
		{name: "analyze-unknown-control", args: []string{"analyze", "github", "a/b", "--controls", "bogusControl"}},
		{name: "analyze-check-as-control", args: []string{"analyze", "github", "a/b", "--controls", "container.forbidden_tags"}},
		{name: "analyze-bad-min-score", args: []string{"analyze", "github", "a/b", "--min-score", "Z"}},
		{name: "analyze-min-score-bad-stage", args: []string{"analyze", "github", "a/b", "--min-score", "sanity=A"}},
		{
			name: "analyze-min-score-env-ignored",
			args: []string{"analyze", "github", "a/b"},
			env:  []string{"PLUMBER_ANALYZE_MIN_SCORE=Z"},
		},
		{
			name:   "analyze-min-score-from-config",
			args:   []string{"analyze", "github", "a/b", "-c", "min-score.plumber.yaml"},
			inputs: []string{"min-score.plumber.yaml"},
		},
		{name: "analyze-unknown-skip-control", args: []string{"analyze", "github", "a/b", "--skip-controls", "bogusControl"}},
		{
			name: "analyze-controls-and-skip-controls",
			args: []string{"analyze", "github", "a/b", "--controls", "container", "--skip-controls", "container"},
		},
		{name: "analyze-bad-threshold", args: []string{"analyze", "github", "a/b", "--threshold", "150"}},
		{name: "analyze-bad-provider", args: []string{"analyze", "bogus", "a/b"}},
		{name: "analyze-host-without-scheme", args: []string{"analyze", "github", "github.com/a/b"}},
		{name: "analyze-host-without-subcommand", args: []string{"analyze", "github.com/a/b"}},
		{name: "analyze-host-contradicts-provider", args: []string{"analyze", "gitlab", "https://github.com/a/b"}},
		{name: "analyze-self-hosted-gitlab-no-token", args: []string{"analyze", "gitlab", "https://gitlab.example.com/a/b"}},
		{
			name:   "analyze-config-off",
			args:   []string{"analyze", "github", "a/b", "-c", "overlay.plumber.yaml", "--controls", "container"},
			inputs: []string{"overlay.plumber.yaml"},
		},
		{
			name:   "analyze-config-v0",
			args:   []string{"analyze", "github", "a/b", "-c", "legacy.plumber.yaml"},
			inputs: []string{"legacy.plumber.yaml"},
		},
		{name: "analyze-config-found", args: []string{"analyze", "github", "a/b"}, inputs: []string{".plumber.yaml"}},
		{name: "analyze-no-config", args: []string{"analyze", "github", "a/b", "--no-config"}, inputs: []string{".plumber.yaml"}},
		{
			name:   "analyze-config-and-no-config",
			args:   []string{"analyze", "github", "a/b", "-c", "overlay.plumber.yaml", "--no-config"},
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
