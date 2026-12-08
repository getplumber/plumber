//go:build cli && e2e

package e2e

import "testing"

// TestGitLabIssue102 covers ISSUE-102, an image on a forbidden tag (branch issue-102).
// The rewrite has no --config yet (step 7 of docs/project-structure.md), so
// the row runs the default configuration and ISSUE-103 fires too.
func TestGitLabIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name: "forbidden-tags-only",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-102", "--controls", "container.image_must_not_use_forbidden_tags", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

// TestGitLabIssue103 covers ISSUE-103, an image not pinned by digest (branch issue-103).
func TestGitLabIssue103(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-103", "--controls", "container.image_must_not_use_forbidden_tags", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}
