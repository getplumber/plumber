//go:build cli && e2e

package e2e

import "testing"

func TestGitHubIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name: "forbidden-tags-only",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-102", "--controls", "github.workflow.container", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-103", "--controls", "github.workflow.container", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-203", "--controls", "github.workflow.env", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-207", "--controls", "github.workflow.run", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-209", "--controls", "github.workflow.run", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-302", "--controls", "github.workflow.secrets", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue307(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-307", "--controls", "github.workflow.secrets", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-309", "--controls", "github.workflow.secrets", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue310(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-310", "--controls", "github.workflow.secrets", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue402(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-402", "--controls", "github.workflow.uses", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-410", "--controls", "github.workflow.jobs", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-411", "--controls", "github.workflow.run", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue412(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-412", "--controls", "github.workflow.services", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue413(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-413", "--controls", "github.workflow.services", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-417", "--controls", "github.workflow.uses", "--config", "required-action.plumber.yaml", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-423", "--controls", "github.workflow.syntax", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-501", "--controls", "github.repository.protection", "--config", "protected-fixture-branch.plumber.yaml", "-o", "report.json"},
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
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-505", "--controls", "github.repository.protection", "--config", "code-owner-approval.plumber.yaml", "-o", "report.json"},
			inputs: []string{"code-owner-approval.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue510(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "version-tags",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-510", "--controls", "github.repository.protection", "--config", "version-tags.plumber.yaml", "-o", "report.json"},
			inputs: []string{"version-tags.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue511(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "self-hosted-runners",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-511", "--controls", "github.workflow.runners", "--config", "self-hosted-runners.plumber.yaml", "-o", "report.json"},
			inputs: []string{"self-hosted-runners.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue512(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "self-hosted-runners",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-512", "--controls", "github.workflow.runners", "--config", "self-hosted-runners.plumber.yaml", "-o", "report.json"},
			inputs: []string{"self-hosted-runners.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue701(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "no-trusted-owner",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-701", "--controls", "github.workflow.uses", "--config", "no-trusted-owner.plumber.yaml", "-o", "report.json"},
			inputs: []string{"no-trusted-owner.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue702(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-702", "--controls", "github.workflow.uses", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue703(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-703", "--controls", "github.workflow.uses", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue705(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-705", "--controls", "github.workflow.triggers", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue707(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-707", "--controls", "github.workflow.uses", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue713(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "no-trusted-source",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-713", "--controls", "github.workflow.uses", "--config", "no-trusted-source.plumber.yaml", "-o", "report.json"},
			inputs: []string{"no-trusted-source.plumber.yaml"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-714", "--controls", "github.workflow.uses", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-715", "--controls", "github.workflow.uses", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue716(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-716", "--controls", "github.workflow.uses", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue718(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-718", "--controls", "github.workflow.uses", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-801", "--controls", "github.workflow.permissions", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue802(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-802", "--controls", "github.workflow.triggers", "-o", "report.json"},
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
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-803", "--controls", "github.workflow.permissions", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue804(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "github", githubTarget, "--ref", "issue-804", "--controls", "github.workflow.triggers", "-o", "report.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubIssue1010(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise-required",
			args:   []string{"analyze", "--provider", "github", githubTarget, "--ref", "main", "--controls", "mise", "--config", "mise-required.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise-required.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}

func TestGitHubMiseExample(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise",
			args:   []string{"analyze", "--provider", "github", githubMiseTarget, "--ref", "9fc3759b7df75a81ad8bea402d83017a3ad7c0a2", "--controls", "mise", "--config", "mise.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise.plumber.yaml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runE2E(t, providerGitHub, tt)
		})
	}
}
