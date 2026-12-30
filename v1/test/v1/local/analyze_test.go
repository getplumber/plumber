//go:build cli

package local

import "testing"

func TestAnalyze(t *testing.T) {
	t.Parallel()
	tests := []cliCase{
		{name: "analyze-no-provider", args: []string{"analyze"}},
		{name: "analyze-bad-target", args: []string{"analyze", "notaurl::x"}},
		{name: "analyze-github-no-token", args: []string{"analyze", "--provider", "github", "a/b"}},
		{name: "analyze-gitlab-no-token", args: []string{"analyze", "--provider", "gitlab", "a/b"}},
		{name: "analyze-unknown-control", args: []string{"analyze", "--provider", "github", "a/b", "--controls", "bogusControl"}},
		{name: "analyze-control-without-its-block", args: []string{"analyze", "--provider", "github", "a/b", "--controls", "variables"}},
		{name: "analyze-check-as-control", args: []string{"analyze", "--provider", "github", "a/b", "--controls", "gitlab.ci.image.forbidden_tags"}},
		{name: "analyze-other-provider-control", args: []string{"analyze", "--provider", "github", "a/b", "--controls", "gitlab.ci.image"}},
		{name: "analyze-bad-min-score", args: []string{"analyze", "--provider", "github", "a/b", "--min-score", "Z"}},
		{name: "analyze-min-score-grade", args: []string{"analyze", "--provider", "github", "a/b", "--min-score", "B"}},
		{
			name: "analyze-min-score-env-ignored",
			args: []string{"analyze", "--provider", "github", "a/b"},
			env:  []string{"PLUMBER_ANALYZE_MIN_SCORE=Z"},
		},
		{
			name:   "analyze-min-score-from-config",
			args:   []string{"analyze", "--provider", "github", "a/b", "-c", "min-score.plumber.yaml"},
			inputs: []string{"min-score.plumber.yaml"},
		},
		{name: "analyze-unknown-skip-control", args: []string{"analyze", "--provider", "github", "a/b", "--skip-controls", "bogusControl"}},
		{
			name: "analyze-controls-and-skip-controls",
			args: []string{"analyze", "--provider", "github", "a/b", "--controls", "github.workflow.container", "--skip-controls", "github.workflow.container"},
		},
		{name: "analyze-bad-threshold", args: []string{"analyze", "--provider", "github", "a/b", "--threshold", "150"}},
		{name: "analyze-bad-provider", args: []string{"analyze", "--provider", "bogus", "a/b"}},
		{name: "analyze-path-without-provider", args: []string{"analyze", "a/b"}},
		{name: "analyze-unknown-host", args: []string{"analyze", "https://code.example.com/a/b"}},
		{name: "analyze-host-without-scheme", args: []string{"analyze", "--provider", "github", "github.com/a/b"}},
		{name: "analyze-host-contradicts-provider", args: []string{"analyze", "--provider", "gitlab", "https://github.com/a/b"}},
		{name: "analyze-self-hosted-gitlab-no-token", args: []string{"analyze", "https://gitlab.example.com/a/b"}},
		{
			name:   "analyze-offline",
			args:   []string{"analyze", "--offline", "-o", "-"},
			inputs: []string{".github"},
			clone:  "git@github.com:a/b.git",
		},
		{name: "analyze-offline-with-target", args: []string{"analyze", "--offline", "a/b"}, inputs: []string{".github"}},
		{name: "analyze-offline-with-ref", args: []string{"analyze", "--offline", "--ref", "main", "--provider", "github"}, inputs: []string{".github"}},
		{name: "analyze-offline-no-origin", args: []string{"analyze", "--offline", "-o", "-"}, inputs: []string{".github"}, clone: noOrigin},
		{name: "analyze-offline-not-a-clone", args: []string{"analyze", "--offline", "-o", "-"}, inputs: []string{".github"}},
		{name: "analyze-offline-imports", args: []string{"analyze", "--offline", "-o", "-"}, dir: "imports"},
		{name: "analyze-offline-attack-path", args: []string{"analyze", "--offline", "-o", "-"}, dir: "issue-title"},
		{name: "analyze-offline-fork-files", args: []string{"analyze", "--offline", "--controls", "github.workflow.triggers", "-o", "-"}, dir: "fork-files"},
		{name: "analyze-offline-dependencies", args: []string{"analyze", "--offline", "-o", "-"}, dir: "dependencies"},
		{name: "analyze-offline-gitlab-cache", args: []string{"analyze", "--offline", "--controls", "gitlab.ci.cache", "-o", "-"}, dir: "gitlab-cache"},
		{name: "analyze-offline-text-attack-path", args: []string{"analyze", "--offline"}, dir: "issue-title"},
		{name: "analyze-offline-text-dependencies", args: []string{"analyze", "--offline"}, dir: "dependencies"},
		{name: "analyze-offline-text-findings", args: []string{"analyze", "--offline", "--findings"}, dir: "dependencies"},
		{name: "analyze-offline-text-gitlab", args: []string{"analyze", "--offline", "--controls", "gitlab.ci.cache", "--min-score", "B"}, dir: "gitlab-cache"},
		{name: "analyze-offline-text-degraded", args: []string{"analyze", "--offline", "--controls", "github.workflow.container,mise"}, dir: "mise-unread"},
		{name: "analyze-offline-text-mise-off", args: []string{"analyze", "--offline"}, dir: "mise-off"},
		{name: "analyze-offline-mise-off", args: []string{"analyze", "--offline", "-o", "-"}, dir: "mise-off"},
		{name: "analyze-offline-text-path-check-off", args: []string{"analyze", "--offline"}, dir: "path-check-off"},
		{name: "analyze-findings-with-json", args: []string{"analyze", "--offline", "--findings", "-o", "-"}, dir: "issue-title"},
		{name: "analyze-offline-min-score-points", args: []string{"analyze", "--offline", "--controls", "gitlab.ci.cache", "--min-score", "80", "-o", "-"}, dir: "gitlab-cache"},
		{name: "analyze-offline-min-score-points-too-low", args: []string{"analyze", "--offline", "--min-score", "80", "-o", "-"}, dir: "issue-title"},
		{name: "analyze-offline-min-score-letter", args: []string{"analyze", "--offline", "--controls", "gitlab.ci.cache", "--min-score", "b", "-o", "-"}, dir: "gitlab-cache"},
		{name: "analyze-offline-min-score-letter-too-low", args: []string{"analyze", "--offline", "--min-score", "B", "-o", "-"}, dir: "dependencies"},
		{name: "analyze-offline-nothing", args: []string{"analyze", "--offline"}},
		{name: "analyze-offline-gitlab", args: []string{"analyze", "--offline", "-o", "-"}, inputs: []string{".gitlab-ci.yml"}, clone: "https://gitlab.com/g/p.git"},
		{name: "analyze-offline-merged", args: []string{"analyze", "--offline", "-o", "-"}, inputs: []string{".github", ".gitlab-ci.yml"}},
		{
			name:   "analyze-offline-block-control",
			args:   []string{"analyze", "--offline", "--controls", "gitlab.ci.image", "-o", "-"},
			inputs: []string{".github", ".gitlab-ci.yml"},
		},
		{
			name:   "analyze-offline-group",
			args:   []string{"analyze", "--offline", "--controls", "gitlab.ci", "-o", "-"},
			inputs: []string{".github", ".gitlab-ci.yml"},
		},
		{
			name:   "analyze-offline-include-local",
			args:   []string{"analyze", "--offline", "--ci-file", "gitlab/local.yml", "-o", "-"},
			inputs: []string{"gitlab"},
		},
		{
			name:   "analyze-offline-include-wildcard",
			args:   []string{"analyze", "--offline", "--ci-file", "wildcard/ci.yml", "--controls", "gitlab.ci.image", "-o", "-"},
			inputs: []string{"wildcard"},
		},
		{
			name:   "analyze-offline-include-warning",
			args:   []string{"analyze", "--offline", "--ci-file", "gitlab/remote.yml", "-o", "-"},
			inputs: []string{"gitlab"},
		},
		{
			name:   "analyze-offline-ci-file-from-config",
			args:   []string{"analyze", "--offline", "-c", "ci-file.plumber.yaml", "-o", "-"},
			inputs: []string{"gitlab", "ci-file.plumber.yaml"},
		},
		{
			name:   "analyze-offline-authorized-runners",
			args:   []string{"analyze", "--offline", "-c", "runners.plumber.yaml", "--controls", "gitlab.ci.runners", "-o", "-"},
			inputs: []string{"runners", "runners.plumber.yaml"},
		},
		{
			name: "analyze-offline-github-authorized-runners",
			args: []string{"analyze", "--offline", "-c", "runners.plumber.yaml", "--controls", "github.workflow.runners", "-o", "-"},
			dir:  "github-runners",
		},
		{
			name: "analyze-offline-github-lockfile",
			args: []string{"analyze", "--offline", "--controls", "github.workflow.uses", "-o", "-"},
			env:  []string{"GITHUB_REPOSITORY=b/r"},
			dir:  "github-lockfile",
		},
		{
			name: "analyze-offline-github-own-action",
			args: []string{"analyze", "--offline", "--controls", "github.workflow.uses", "-o", "-"},
			dir:  "github-own-action",
		},
		{
			name:   "analyze-offline-forbidden-versions",
			args:   []string{"analyze", "--offline", "--ci-file", "versions/ci.yml", "--controls", "gitlab.ci.include", "-o", "-"},
			env:    []string{"CI_DEFAULT_BRANCH=develop"},
			inputs: []string{"versions"},
		},
		{
			name: "analyze-offline-pinned-includes",
			args: []string{"analyze", "--offline", "--controls", "gitlab.ci.include", "-o", "-"},
			env:  []string{"CI_SERVER_FQDN=gitlab.com", "CI_PROJECT_PATH=me/app", "CI_DEFAULT_BRANCH=main"},
			dir:  "pinned-includes",
		},
		{
			name:   "analyze-offline-untrusted-components",
			args:   []string{"analyze", "--offline", "--ci-file", "components/ci.yml", "--controls", "gitlab.ci.include", "-o", "-"},
			env:    []string{"CI_SERVER_FQDN=git.acme.io", "CI_PROJECT_PATH=acme/app"},
			inputs: []string{"components"},
		},
		{
			name:   "analyze-offline-degraded",
			args:   []string{"analyze", "--offline", "-c", "degraded.plumber.yaml", "--controls", "gitlab.ci.runners", "-o", "-"},
			inputs: []string{"degraded", "degraded.plumber.yaml"},
		},
		{name: "analyze-offline-mise-paths", args: []string{"analyze", "--offline", "-o", "-"}, dir: "mise-paths"},
		{name: "analyze-offline-mise-required", args: []string{"analyze", "--offline", "-o", "-"}, dir: "mise-required"},
		{name: "analyze-offline-mise-nested", args: []string{"analyze", "--offline", "-o", "-"}, dir: "mise-nested"},
		{name: "analyze-offline-mise-unread", args: []string{"analyze", "--offline", "--controls", "github.workflow.container,mise", "-o", "-"}, dir: "mise-unread"},
		{
			name:   "analyze-offline-mise-issue-1001",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1001"},
		},
		{
			name:   "analyze-offline-mise-issue-1002",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1002"},
		},
		{
			name:   "analyze-offline-mise-issue-1003",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1003"},
		},
		{
			name:   "analyze-offline-mise-issue-1004",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1004"},
		},
		{
			name:   "analyze-offline-mise-issue-1005",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1005"},
		},
		{
			name:   "analyze-offline-mise-issue-1006",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1006"},
		},
		{
			name:   "analyze-offline-mise-issue-1007",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1007"},
		},
		{
			name:   "analyze-offline-mise-issue-1008",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1008"},
		},
		{
			name:   "analyze-offline-mise-issue-1009",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1009"},
		},
		{
			name:   "analyze-offline-mise-issue-1011",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1011"},
		},
		{
			name:   "analyze-offline-mise-issue-1012",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1012"},
		},
		{
			name:   "analyze-offline-mise-issue-1013",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1013"},
		},
		{
			name:   "analyze-offline-mise-issue-1014",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1014"},
		},
		{
			name:   "analyze-offline-mise-tools-off",
			args:   []string{"analyze", "--offline", "-c", "mise-tools-off.plumber.yaml", "--controls", "mise.sources", "-o", "-"},
			dir:    "mise-sources/issue-1014",
			inputs: []string{"mise-tools-off.plumber.yaml"},
		},
		{
			name:   "analyze-offline-mise-sources-alone",
			args:   []string{"analyze", "--offline", "-c", "mise-sources-alone.plumber.yaml", "--controls", "mise.sources", "-o", "-"},
			dir:    "mise-lockfile/issue-1001",
			inputs: []string{"mise-sources-alone.plumber.yaml"},
		},
		{
			name:   "analyze-offline-mise-issue-1015",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1015"},
		},
		{
			name:   "analyze-offline-mise-issue-1016",
			args:   []string{"analyze", "--offline", "-c", "mise-sources.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-sources.plumber.yaml", "mise-sources/issue-1016"},
		},
		{
			name:   "analyze-offline-mise-issue-1017",
			args:   []string{"analyze", "--offline", "-c", "mise-tasks.plumber.yaml", "--controls", "mise", "-o", "-"},
			dir:    "mise-tasks/issue-1017",
			inputs: []string{"mise-tasks.plumber.yaml"},
		},
		{
			name:   "analyze-offline-mise-issue-1018",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1018"},
		},
		{
			name:   "analyze-offline-mise-issue-1019",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			inputs: []string{"mise-lockfile.plumber.yaml", "mise-lockfile/issue-1019"},
		},
		{
			name:   "analyze-offline-mise-locked",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			dir:    "mise-lockfile/locked",
			inputs: []string{"mise-lockfile.plumber.yaml"},
		},
		{
			name:   "analyze-offline-mise-tasks",
			args:   []string{"analyze", "--offline", "-c", "mise-tasks.plumber.yaml", "--controls", "mise", "-o", "-"},
			dir:    "mise-tasks/declared",
			inputs: []string{"mise-tasks.plumber.yaml"},
		},
		{
			name:   "analyze-offline-mise-lockfile-unread",
			args:   []string{"analyze", "--offline", "-c", "mise-lockfile.plumber.yaml", "--controls", "mise", "-o", "-"},
			dir:    "mise-lockfile/unread",
			inputs: []string{"mise-lockfile.plumber.yaml"},
		},
		{name: "analyze-ci-file-with-target", args: []string{"analyze", "--provider", "gitlab", "a/b", "--ci-file", "gitlab/local.yml"}},
		{
			name:   "analyze-config-off",
			args:   []string{"analyze", "--provider", "github", "a/b", "-c", "overlay.plumber.yaml", "--controls", "github.workflow.container"},
			inputs: []string{"overlay.plumber.yaml"},
		},
		{
			name:   "analyze-config-v0",
			args:   []string{"analyze", "--provider", "github", "a/b", "-c", "legacy.plumber.yaml"},
			inputs: []string{"legacy.plumber.yaml"},
		},
		{name: "analyze-config-found", args: []string{"analyze", "--provider", "github", "a/b"}, inputs: []string{".plumber.yaml"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			runCase(t, tt)
		})
	}
}
