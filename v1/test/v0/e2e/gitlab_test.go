//go:build cli && e2e

package e2e

import "testing"

func TestGitLabIssue101(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-101", "--controls", "containerImageMustComeFromAuthorizedSources", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "forbidden-tags-only",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-102", "--controls", "containerImageMustNotUseForbiddenTags", "--config", "forbidden-tags-only.plumber.yaml", "-o", "report.json"},
			inputs: []string{"forbidden-tags-only.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue103(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-103", "--controls", "containerImageMustNotUseForbiddenTags", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue203(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-203", "--controls", "pipelineMustNotEnableDebugTrace", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue204(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-204", "--controls", "pipelineMustNotUseUnsafeVariableExpansion", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue205(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-205", "--controls", "pipelineMustNotOverrideJobVariables", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue401(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "hardcoded-jobs",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-401", "--controls", "pipelineMustNotIncludeHardcodedJobs", "--config", "hardcoded-jobs.plumber.yaml", "-o", "report.json"},
			inputs: []string{"hardcoded-jobs.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue402(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-402", "--controls", "externalRefsMustNotCollide", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue405(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "required-template",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-405", "--controls", "pipelineMustIncludeTemplate", "--config", "required-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-template.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue408(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "required-component",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-408", "--controls", "pipelineMustIncludeComponent", "--config", "required-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-component.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue410(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-410", "--controls", "securityJobsMustNotBeWeakened", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue411(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-411", "--controls", "pipelineMustNotExecuteUnverifiedScripts", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue412(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-412", "--controls", "pipelineMustNotUseDockerInDocker", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue413(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-413", "--controls", "pipelineMustNotUseDockerInDocker", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue415(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", gitlabTarget, "--branch", "issue-415", "--controls", "functionMustComeFromAuthorizedSources", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue501(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "protected-fixture-branch",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-501", "--controls", "branchMustBeProtected", "--config", "protected-fixture-branch.plumber.yaml", "-o", "report.json"},
			inputs: []string{"protected-fixture-branch.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue503(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "approval-settings",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-503", "--controls", "mergeRequestApprovalSettingsMustBeCompliant", "--config", "approval-settings.plumber.yaml", "-o", "report.json"},
			inputs: []string{"approval-settings.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue505(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "code-owner-approval",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-505", "--controls", "branchMustBeProtected", "--config", "code-owner-approval.plumber.yaml", "-o", "report.json"},
			inputs: []string{"code-owner-approval.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue506(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "merge-settings",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-506", "--controls", "mergeRequestSettingsMustBeCompliant", "--config", "merge-settings.plumber.yaml", "-o", "report.json"},
			inputs: []string{"merge-settings.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue601(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "security-policy-source",
			args:   []string{"analyze", gitlabTarget, "--branch", "issue-601", "--controls", "projectMustHaveSecurityPolicySource", "--config", "security-policy-source.plumber.yaml", "-o", "report.json"},
			inputs: []string{"security-policy-source.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}
