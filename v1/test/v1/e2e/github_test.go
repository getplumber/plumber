//go:build cli && e2e

package e2e

import "testing"

func TestGitHubIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name: "forbidden-tags-only",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-102", "--controls", "container", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue103(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-103", "--controls", "container", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}
