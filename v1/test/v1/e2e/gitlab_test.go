//go:build cli && e2e

package e2e

import "testing"

func TestGitLabIssue101(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "authorized-sources-only",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-101", "--controls", "container", "--config", "authorized-sources-only.plumber.yaml", "-o", "report.json"},
			inputs: []string{"authorized-sources-only.plumber.yaml"},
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
			name: "forbidden-tags-only",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-102", "--controls", "container", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-103", "--controls", "container", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue201(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "protected-variables",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "variables", "--config", "protected-variables.plumber.yaml", "-o", "report.json"},
			inputs: []string{"protected-variables.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue202(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "masked-variables",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "variables", "--config", "masked-variables.plumber.yaml", "-o", "report.json"},
			inputs: []string{"masked-variables.plumber.yaml"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-203", "--controls", "pipeline", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-204", "--controls", "pipeline", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-205", "--controls", "pipeline", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-401", "--controls", "pipeline", "--config", "hardcoded-jobs.plumber.yaml", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-402", "--controls", "pipeline", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue403(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-403", "--controls", "includes", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue404(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "forbidden-version",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-404", "--controls", "includes", "--config", "forbidden-version.plumber.yaml", "-o", "report.json"},
			inputs: []string{"forbidden-version.plumber.yaml"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-405", "--controls", "pipeline", "--config", "required-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-template.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue406(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "overridden-template",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-406", "--controls", "pipeline", "--config", "overridden-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"overridden-template.plumber.yaml"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-408", "--controls", "pipeline", "--config", "required-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-component.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue409(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "overridden-component",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-409", "--controls", "pipeline", "--config", "overridden-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"overridden-component.plumber.yaml"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-410", "--controls", "pipeline", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-411", "--controls", "pipeline", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-412", "--controls", "pipeline", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-413", "--controls", "pipeline", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue414(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "untrusted-component",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-414", "--controls", "components", "--config", "untrusted-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"untrusted-component.plumber.yaml"},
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
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-415", "--controls", "functions", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "protection", "--config", "protected-fixture-branch.plumber.yaml", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-503", "--controls", "merge_request", "--config", "approval-settings.plumber.yaml", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-505", "--controls", "protection", "--config", "code-owner-approval.plumber.yaml", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-506", "--controls", "merge_request", "--config", "merge-settings.plumber.yaml", "-o", "report.json"},
			inputs: []string{"merge-settings.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue511(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "authorized-runners",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-401", "--controls", "pipeline", "--config", "authorized-runners.plumber.yaml", "-o", "report.json"},
			inputs: []string{"authorized-runners.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue512(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "unknown-runner",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-512", "--controls", "pipeline", "--config", "unknown-runner.plumber.yaml", "-o", "report.json"},
			inputs: []string{"unknown-runner.plumber.yaml"},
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
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-601", "--controls", "project", "--config", "security-policy-source.plumber.yaml", "-o", "report.json"},
			inputs: []string{"security-policy-source.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabIssue1010(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise-required",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "main", "--controls", "mise", "--config", "mise-required.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise-required.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}

func TestGitLabMiseExample(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise",
			args:   []string{"analyze", "--provider", "gitlab", gitlabMiseTarget, "--ref", "e90969f1bec9336bf7c154fb5d0266e1e50a913d", "--controls", "mise", "--config", "mise.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitLab, tt)
		})
	}
}
