//go:build cli && e2e

package e2e

import "testing"

func TestGitLabIssue101(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "authorized-sources-only",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-101", "--controls", "gitlab.ci.image", "--config", "authorized-sources-only.plumber.yaml", "-o", "report.json"},
			inputs: []string{"authorized-sources-only.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue102(t *testing.T) {
	tests := []e2eCase{
		{
			name: "forbidden-tags-only",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-102", "--controls", "gitlab.ci.image", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue103(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-103", "--controls", "gitlab.ci.image", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue201(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "protected-variables",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "gitlab.project.variables", "--config", "protected-variables.plumber.yaml", "-o", "report.json"},
			inputs: []string{"protected-variables.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue202(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "masked-variables",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "gitlab.project.variables", "--config", "masked-variables.plumber.yaml", "-o", "report.json"},
			inputs: []string{"masked-variables.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue203(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-203", "--controls", "gitlab.ci.variables", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue204(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-204", "--controls", "gitlab.ci.script", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue205(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-205", "--controls", "gitlab.ci.variables", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue401(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "hardcoded-jobs",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-401", "--controls", "gitlab.ci.jobs", "--config", "hardcoded-jobs.plumber.yaml", "-o", "report.json"},
			inputs: []string{"hardcoded-jobs.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue402(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-402", "--controls", "gitlab.ci.include", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue403(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-403", "--controls", "gitlab.ci.include", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue404(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "forbidden-version",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-404", "--controls", "gitlab.ci.include", "--config", "forbidden-version.plumber.yaml", "-o", "report.json"},
			inputs: []string{"forbidden-version.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue405(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "required-template",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-405", "--controls", "gitlab.ci.include", "--config", "required-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-template.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue406(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "overridden-template",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-406", "--controls", "gitlab.ci.include", "--config", "overridden-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"overridden-template.plumber.yaml"},
		},
		{
			name:   "hidden-job",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-406-hidden-job", "--controls", "gitlab.ci.include", "--config", "overridden-template.plumber.yaml", "-o", "report.json"},
			inputs: []string{"overridden-template.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue408(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "required-component",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-408", "--controls", "gitlab.ci.include", "--config", "required-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"required-component.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue409(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "overridden-component",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-409", "--controls", "gitlab.ci.include", "--config", "overridden-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"overridden-component.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue410(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-410", "--controls", "gitlab.ci.jobs", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue411(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-411", "--controls", "gitlab.ci.script", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue412(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-412", "--controls", "gitlab.ci.services", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue413(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-413", "--controls", "gitlab.ci.services", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue414(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "untrusted-component",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-414", "--controls", "gitlab.ci.include", "--config", "untrusted-component.plumber.yaml", "-o", "report.json"},
			inputs: []string{"untrusted-component.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue415(t *testing.T) {
	tests := []e2eCase{
		{
			name: "default",
			args: []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-415", "--controls", "gitlab.ci.run", "-o", "report.json"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue501(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "protected-fixture-branch",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-501", "--controls", "gitlab.project.protection", "--config", "protected-fixture-branch.plumber.yaml", "-o", "report.json"},
			inputs: []string{"protected-fixture-branch.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue503(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "approval-settings",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-503", "--controls", "gitlab.project.merge_request", "--config", "approval-settings.plumber.yaml", "-o", "report.json"},
			inputs: []string{"approval-settings.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue505(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "code-owner-approval",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-505", "--controls", "gitlab.project.protection", "--config", "code-owner-approval.plumber.yaml", "-o", "report.json"},
			inputs: []string{"code-owner-approval.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue506(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "merge-settings",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-506", "--controls", "gitlab.project.merge_request", "--config", "merge-settings.plumber.yaml", "-o", "report.json"},
			inputs: []string{"merge-settings.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue511(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "authorized-runners",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-401", "--controls", "gitlab.ci.runners", "--config", "authorized-runners.plumber.yaml", "-o", "report.json"},
			inputs: []string{"authorized-runners.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue512(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "unknown-runner",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-512", "--controls", "gitlab.ci.runners", "--config", "unknown-runner.plumber.yaml", "-o", "report.json"},
			inputs: []string{"unknown-runner.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue601(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "security-policy-source",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-601", "--controls", "gitlab.project.security_policy", "--config", "security-policy-source.plumber.yaml", "-o", "report.json"},
			inputs: []string{"security-policy-source.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabIssue1010(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise-required",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "main", "--controls", "mise", "--config", "mise-required.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise-required.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabMiseExample(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "mise",
			args:   []string{"analyze", "--provider", "gitlab", gitlabMiseTarget, "--ref", "e90969f1bec9336bf7c154fb5d0266e1e50a913d", "--controls", "mise", "--config", "mise.plumber.yaml", "-o", "report.json"},
			inputs: []string{"mise.plumber.yaml"},
		},
	}
	runRows(t, providerGitLab, tests)
}

func TestGitLabWithoutToken(t *testing.T) {
	tests := []e2eCase{
		{
			name:   "public-project",
			args:   []string{"analyze", "--provider", "gitlab", gitlabTarget, "--ref", "issue-102", "--controls", "gitlab.ci.image,gitlab.project.protection", "-o", "report.json"},
			public: true,
		},
	}
	runRows(t, providerGitLab, tests)
}
