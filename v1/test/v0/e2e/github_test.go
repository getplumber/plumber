//go:build cli && e2e

package e2e

import "testing"

func TestGitHubIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "forbidden-tags-only",
			args:   []string{"analyze", githubTarget, "--branch", "issue-102", "--controls", "containerImageMustNotUseForbiddenTags", "--config", "forbidden-tags-only.plumber.yaml", "-o", "report.json"},
			inputs: []string{"forbidden-tags-only.plumber.yaml"},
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
			args: []string{"analyze", githubTarget, "--branch", "issue-103", "--controls", "containerImageMustNotUseForbiddenTags", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue203(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-203", "--controls", "pipelineMustNotEnableDebugTrace", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue207(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-207", "--controls", "workflowMustNotInjectUserInputInScripts", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue209(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-209", "--controls", "workflowMustNotWriteUntrustedContentToGitHubEnv", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue302(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-302", "--controls", "reusableWorkflowsMustNotInheritSecrets", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue309(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-309", "--controls", "workflowMustNotExportEntireSecretsContext", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue410(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-410", "--controls", "securityJobsMustNotBeWeakened", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue411(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-411", "--controls", "pipelineMustNotExecuteUnverifiedScripts", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue417(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "required-action",
			args:   []string{"analyze", githubTarget, "--branch", "issue-417", "--controls", "workflowMustIncludeRequiredActions", "--config", "required-action.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-action.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue423(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-423", "--controls", "workflowsMustBeValid", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue501(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "protected-fixture-branch",
			args:   []string{"analyze", githubTarget, "--branch", "issue-501", "--controls", "branchMustBeProtected", "--config", "protected-fixture-branch.plumber.yaml", "-o", "report.json"},
			inputs: []string{"protected-fixture-branch.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue505(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "code-owner-approval",
			args:   []string{"analyze", githubTarget, "--branch", "issue-505", "--controls", "branchMustBeProtected", "--config", "code-owner-approval.plumber.yaml", "-o", "report.json"},
			inputs: []string{"code-owner-approval.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue714(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-714", "--controls", "actionsMustNotExecuteMutableRemoteCode", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue715(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-715", "--controls", "actionsMustNotExecuteMutableRemoteCode", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue801(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-801", "--controls", "workflowsMustDeclarePermissions", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue803(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", githubTarget, "--branch", "issue-803", "--controls", "workflowMustNotGrantPermissionsWriteAll", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}
