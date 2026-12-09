package control

import (
	"reflect"
	"testing"

	"github.com/getplumber/plumber/capability"
	"github.com/getplumber/plumber/configuration"
	"github.com/getplumber/plumber/internal/ir"
)

func ghLabels(labels ...string) runnerAsk {
	var rl []ir.RunnerLabel
	for _, l := range labels {
		rl = append(rl, ir.RunnerLabel{Label: l})
	}
	return githubAsk(rl, "", nil)
}

func glTags(tags ...string) runnerAsk {
	a, _ := runnerAsks(ir.Job{Tags: tags}, configuration.ProviderGitLab)
	return a[0]
}

// ruleOf compiles a GitHub rule (patterns folded); gitlabRuleOf a GitLab one.
func ruleOf(c configuration.AuthorizedRunnersControlConfig) runnerRule {
	return compileRunnerRule(&c, true)
}

func gitlabRuleOf(c configuration.AuthorizedRunnersControlConfig) runnerRule {
	return compileRunnerRule(&c, false)
}

// The verdict of one runner under one rule, on the cases of plumber#680: the on-demand
// runner passes the key=value entry and the exact expression entry (whitespace inside
// `${{ }}` ignored), a static or other expression label fails the exact entry, a run
// counter never makes a runner unknowable, a GitLab job naming no tag fails the hosted rule
// on gitlab.com only.
func TestRunnerJudgeVerdict(t *testing.T) {
	onDemand := ruleOf(configuration.AuthorizedRunnersControlConfig{
		AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"runs-on=*", "runner=*"}}},
		ForbiddenLabels:   []string{"*-gpu"},
	})
	exact := ruleOf(configuration.AuthorizedRunnersControlConfig{
		AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"runs-on=${{github.run_id}}"}}},
	})
	hostedOnly := ruleOf(configuration.AuthorizedRunnersControlConfig{ForbidGithubOrGitlabHostedRunners: true})
	corp := configuration.AuthorizedRunnersControlConfig{
		AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"corp", "linux"}}},
		ForbiddenLabels:   []string{"*-gpu"},
	}
	corpGroup := ruleOf(configuration.AuthorizedRunnersControlConfig{
		AuthorizedRunners: []configuration.AuthorizedRunner{{Group: "corp-*"}},
	})
	ghGroup := func(group string) runnerAsk { return githubAsk(nil, group, nil) }
	type want struct{ status, reason string }
	tests := map[string]struct {
		judge runnerJudge
		ask   runnerAsk
		want  want
	}{
		"on-demand list passes": {
			judge: runnerJudge{rule: onDemand, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=${{ github.run_id }}", "runner=8cpu-linux-x64", "disk=large"),
		},
		"on-demand missing runner label": {
			judge: runnerJudge{rule: onDemand, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=${{ github.run_id }}", "disk=large"),
			want:  want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"exact expression entry passes, whitespace ignored": {
			judge: runnerJudge{rule: exact, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=${{ github.run_id }}"),
		},
		"exact expression entry refuses a static label": {
			judge: runnerJudge{rule: exact, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=foo"),
			want:  want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"exact expression entry refuses another expression": {
			judge: runnerJudge{rule: exact, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=${{ inputs.x }}"),
			want:  want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"input runner could be forbidden": {
			judge: runnerJudge{rule: onDemand, provider: configuration.ProviderGitHub},
			ask:   ghLabels("runs-on=${{ inputs.size }}", "runner=8cpu"),
			want:  want{runnerUnknowable, "and `runs-on=${{ inputs.size }}` could hold a forbidden label"},
		},
		"hosted label": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitHub},
			ask:   ghLabels("macos-14"),
			want:  want{runnerUnauthorized, "which a GitHub-hosted runner can pick up"},
		},
		"hosted label next to a self-hosted one": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitHub},
			ask:   ghLabels("self-hosted", "ubuntu-latest"),
		},
		"gitlab.com untagged": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitLab, gitlabSaaS: true},
			ask:   glTags(),
			want:  want{runnerUnauthorized, "which a GitLab.com hosted runner can pick up"},
		},
		"self-managed untagged": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitLab},
			ask:   glTags(),
		},
		"github labels ignore case: authorized": {
			judge: runnerJudge{rule: ruleOf(corp), provider: configuration.ProviderGitHub},
			ask:   ghLabels("self-hosted", "Corp", "Linux"),
		},
		"github labels ignore case: forbidden": {
			judge: runnerJudge{rule: ruleOf(corp), provider: configuration.ProviderGitHub},
			ask:   ghLabels("self-hosted", "corp", "linux", "Big-GPU"),
			want:  want{runnerUnauthorized, "and `Big-GPU` is a forbidden label"},
		},
		"github labels ignore case: hosted": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitHub},
			ask:   ghLabels("Ubuntu-Latest"),
			want:  want{runnerUnauthorized, "which a GitHub-hosted runner can pick up"},
		},
		"gitlab tags keep their case": {
			judge: runnerJudge{rule: gitlabRuleOf(corp), provider: configuration.ProviderGitLab},
			ask:   glTags("Corp", "Linux"),
			want:  want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"group from an expression": {
			judge: runnerJudge{rule: corpGroup, provider: configuration.ProviderGitHub},
			ask:   ghGroup("${{ inputs.g }}"),
			want:  want{runnerUnknowable, "whose expressions decide whether it is an authorized runner"},
		},
		"group not authorized": {
			judge: runnerJudge{rule: corpGroup, provider: configuration.ProviderGitHub},
			ask:   ghGroup("other"),
			want:  want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"hosted runner refused even when an entry authorizes it": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners:                 []configuration.AuthorizedRunner{{Labels: []string{"ubuntu-*"}}},
				ForbidGithubOrGitlabHostedRunners: true,
			}), provider: configuration.ProviderGitHub},
			ask:  ghLabels("ubuntu-latest"),
			want: want{runnerUnauthorized, "which a GitHub-hosted runner can pick up"},
		},
		"gitlab.com hosted runner refused even when an entry authorizes it": {
			judge: runnerJudge{rule: gitlabRuleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners:                 []configuration.AuthorizedRunner{{Labels: []string{"saas-*"}}},
				ForbidGithubOrGitlabHostedRunners: true,
			}), provider: configuration.ProviderGitLab, gitlabSaaS: true},
			ask:  glTags("saas-linux-small-amd64"),
			want: want{runnerUnauthorized, "which a GitLab.com hosted runner can pick up"},
		},
		"a label hosted runners lack keeps an authorized job off them": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners:                 []configuration.AuthorizedRunner{{Labels: []string{"corp", "linux"}}},
				ForbidGithubOrGitlabHostedRunners: true,
			}), provider: configuration.ProviderGitHub},
			ask: ghLabels("corp", "linux", "ubuntu-latest"),
		},
		"group authorized": {
			judge: runnerJudge{rule: corpGroup, provider: configuration.ProviderGitHub},
			ask:   ghGroup("Corp-Runners"),
		},
		"a group that does not compile authorizes nothing": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners: []configuration.AuthorizedRunner{{Group: "corp["}},
			}), provider: configuration.ProviderGitHub},
			ask:  ghGroup("corp-a"),
			want: want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"a label that does not compile drops its entry": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"linux", "corp["}}},
			}), provider: configuration.ProviderGitHub},
			ask:  ghLabels("linux"),
			want: want{runnerUnauthorized, "which satisfies no authorized runner"},
		},
		"a wildcard does not match the text of an expression": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"*corp*"}}},
			}), provider: configuration.ProviderGitHub},
			ask:  ghLabels("${{ vars.CORP_RUNNER }}"),
			want: want{runnerUnknowable, "whose expressions decide whether it is an authorized runner"},
		},
		"a forbidden wildcard does not match the text of an expression": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				ForbiddenLabels: []string{"*gpu*"},
			}), provider: configuration.ProviderGitHub},
			ask:  ghLabels("${{ inputs.use_gpu_or_not }}"),
			want: want{runnerUnknowable, "and `${{ inputs.use_gpu_or_not }}` could hold a forbidden label"},
		},
		"expression over several lines could be hosted": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitHub},
			ask:   ghLabels("${{ inputs.a ||\n  inputs.b }}"),
			want:  want{runnerUnknowable, "which a GitHub-hosted runner could pick up depending on its expressions"},
		},
		"gitlab percent variable tag could be hosted": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitLab, gitlabSaaS: true},
			ask:   glTags("%RUNNER%"),
			want:  want{runnerUnknowable, "which a GitLab.com hosted runner could pick up depending on its expressions"},
		},
		"gitlab variable pattern authorizes that variable as written": {
			judge: runnerJudge{rule: gitlabRuleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"$RUNNER"}}},
			}), provider: configuration.ProviderGitLab},
			ask: glTags("$RUNNER"),
		},
		"a key=value string is authorized as written": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				AuthorizedRunners: []configuration.AuthorizedRunner{{Labels: []string{"team=a/pool=b"}}},
			}), provider: configuration.ProviderGitHub},
			ask: githubAsk([]ir.RunnerLabel{
				{Label: "team=a", Written: "team=a/pool=b"}, {Label: "pool=b", Written: "team=a/pool=b"},
			}, "", nil),
		},
		"a key=value string is forbidden as written": {
			judge: runnerJudge{rule: ruleOf(configuration.AuthorizedRunnersControlConfig{
				ForbiddenLabels: []string{"team=a/*"},
			}), provider: configuration.ProviderGitHub},
			ask: githubAsk([]ir.RunnerLabel{
				{Label: "team=a", Written: "team=a/pool=b"}, {Label: "pool=b", Written: "team=a/pool=b"},
			}, "", nil),
			want: want{runnerUnauthorized, "and `team=a/pool=b` is a forbidden label"},
		},
		"gitlab variable tag could be hosted": {
			judge: runnerJudge{rule: hostedOnly, provider: configuration.ProviderGitLab, gitlabSaaS: true},
			ask:   glTags("$RUNNER"),
			want:  want{runnerUnknowable, "which a GitLab.com hosted runner could pick up depending on its expressions"},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			status, reason := tc.judge.verdict(tc.ask)
			if got := (want{status, reason}); got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Whether some value of a label's expressions could make a pattern match it: never for a
// literal label or a pattern holding an expression; for an expression label, only when the
// literal text around it fits the pattern's literal start and end; a run counter only ever
// adds digits.
func TestLabelCouldMatch(t *testing.T) {
	tests := []struct {
		label, pattern string
		want           bool
	}{
		{"ubuntu-latest", "ubuntu-*", false},
		{"${{ matrix.os }}", "ubuntu-*", true},
		{"runs-on=${{ inputs.x }}", "ubuntu-*", false},
		{"runs-on=${{ inputs.x }}", "*-gpu", true},
		{"runs-on=${{ github.run_id }}", "*-gpu", false},
		{"runs-on=${{ github.run_id }}", "runs-on=1*", true},
		{"runs-on=${{ github.run_id }}", "runs-on=12", true},
		{"runs-on=${{ github.run_id }}", "runs-on=x", false},
		{"runner-${{ github.run_id }}-prod", "runner-*-prod", true},
		{"runner-${{ github.run_id }}-prod", "runner-*-staging", false},
		{"runner-${{ github.run_id }}-prod", "runner-1*-prod", true},
		{"runner-${{ github.run_id }}-prod", "*1-prod", true},
		{"runner-${{ github.run_id }}-prod", "*a-prod", false},
		{"runner-${{ github.run_id }}-prod", "runner-12-prod", true},
		{"runner-${{ github.run_id }}-prod", "runner-1a-prod", false},
		{"pool-${{ inputs.p }}", "corp", false},
		{"${{ inputs.p }}", "corp", true},
		{"runs-on=${{ inputs.x }}", "runs-on=${{ github.run_id }}", false},
		{"${{ inputs.a ||\n  inputs.b }}", "*-gpu", true},
	}
	for _, tc := range tests {
		t.Run(tc.label+" ~ "+tc.pattern, func(t *testing.T) {
			l := newLabel(tc.label, ghExpressionSpan, true)
			if got := l.couldMatch(compileRunnerGlobs([]string{tc.pattern}, true)[0]); got != tc.want {
				t.Errorf("couldMatch = %v, want %v", got, tc.want)
			}
		})
	}
}

// Whitespace inside `${{ }}` is normalized, so the two spellings of one expression compare
// equal; the text around it is left alone.
func TestNormalizeExpressions(t *testing.T) {
	tests := map[string]string{
		"runs-on=${{github.run_id}}":             "runs-on=${{ github.run_id }}",
		"${{  inputs.a   ||  'x' }}/runner=2cpu": "${{ inputs.a || 'x' }}/runner=2cpu",
		"corp linux":                             "corp linux",
		"${{ inputs.a ||\n  inputs.b }}":         "${{ inputs.a || inputs.b }}",
	}
	for in, want := range tests {
		if got := normalizeExpressions(in); got != want {
			t.Errorf("normalizeExpressions(%q) = %q, want %q", in, got, want)
		}
	}
}

// runnerVerdicts judges the jobs in scope only (secrets_access by default, every job with
// allJobs), one verdict per matrix runner, skipping hidden GitLab jobs and GitHub jobs that
// call a reusable workflow.
func TestRunnerVerdicts(t *testing.T) {
	on := true
	secrets := []ir.Capability{{Name: "secrets_access", Tool: "vault", Evidence: "github_actions"}}
	pipeline := &ir.NormalizedPipeline{Jobs: []ir.Job{
		{Name: "ci/deploy", Capabilities: secrets, RunnerLabels: []ir.RunnerLabel{{Label: "ubuntu-latest"}}},
		{Name: "ci/test", RunnerLabels: []ir.RunnerLabel{{Label: "ubuntu-latest"}}},
		{Name: "ci/caller", Capabilities: secrets, ReusableWorkflowUses: "o/r/.github/workflows/w.yml@v1"},
		{Name: "ci/matrix", Capabilities: secrets, RunnerMatrix: []ir.RunnerCombination{
			{Matrix: map[string]string{"os": "corp"}, Labels: []ir.RunnerLabel{{Label: "corp"}}},
			{Matrix: map[string]string{"os": "windows-latest"}, Labels: []ir.RunnerLabel{{Label: "windows-latest"}}},
		}},
	}}
	hosted := func(scope *configuration.RunnerRuleScope) *configuration.AuthorizedRunnersControlConfig {
		return &configuration.AuthorizedRunnersControlConfig{Enabled: &on, AppliesTo: scope, ForbidGithubOrGitlabHostedRunners: true}
	}
	tests := map[string]struct {
		config *configuration.AuthorizedRunnersControlConfig
		want   []string
	}{
		"secrets_access by default": {
			config: hosted(nil),
			want:   []string{"ci/deploy ubuntu-latest", "ci/matrix windows-latest"},
		},
		"every job": {
			config: hosted(&configuration.RunnerRuleScope{AllJobs: true}),
			want:   []string{"ci/deploy ubuntu-latest", "ci/matrix windows-latest", "ci/test ubuntu-latest"},
		},
		"another capability": {
			config: hosted(&configuration.RunnerRuleScope{Capabilities: []string{"code_signing"}}),
		},
		"disabled": {
			config: &configuration.AuthorizedRunnersControlConfig{ForbidGithubOrGitlabHostedRunners: true},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var got []string
			for _, v := range runnerVerdicts(tc.config, pipeline, configuration.ProviderGitHub, "") {
				got = append(got, v.Job+" "+v.Runner)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The control is not evaluable when appliesTo names a capability the run's list does not
// declare, and only then.
func TestMarkUndeclaredRunnerScope(t *testing.T) {
	on := true
	tests := map[string]struct {
		scope     *configuration.RunnerRuleScope
		annotated bool
		want      string
	}{
		"declared default":   {annotated: true},
		"undeclared":         {scope: &configuration.RunnerRuleScope{Capabilities: []string{"code_signing"}}, annotated: true, want: ReasonCapabilityUndeclared},
		"every job":          {scope: &configuration.RunnerRuleScope{AllJobs: true}, annotated: true},
		"not recognized yet": {scope: &configuration.RunnerRuleScope{Capabilities: []string{"code_signing"}}},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pc := &configuration.PlumberConfig{GitHub: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
				JobsMustRunOnAuthorizedRunners: &configuration.AuthorizedRunnersControlConfig{Enabled: &on, AppliesTo: tc.scope, ForbidGithubOrGitlabHostedRunners: true},
			}}}
			result := &AnalysisResult{GitHubPipeline: &ir.NormalizedPipeline{
				CapabilitiesAnnotated: tc.annotated,
				DeclaredCapabilities:  []string{"secret_detection", "secrets_access"},
			}}
			markUndeclaredRunnerScope(result, pc, configuration.ProviderGitHub)
			if got := result.NotEvaluable[controlAuthorizedRunners]; got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}

// The producer and the consumer of DeclaredCapabilities together: after the real
// capability.Annotate, the default secrets_access scope is declared and the control stays
// evaluable, while an undeclared one is marked.
func TestMarkUndeclaredRunnerScope_AfterAnnotate(t *testing.T) {
	on := true
	tests := map[string]struct {
		scope *configuration.RunnerRuleScope
		want  string
	}{
		"default scope":         {},
		"undeclared capability": {scope: &configuration.RunnerRuleScope{Capabilities: []string{"code_signing"}}, want: ReasonCapabilityUndeclared},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			pc := &configuration.PlumberConfig{GitHub: &configuration.ProviderConfig{Controls: configuration.ControlsConfig{
				JobsMustRunOnAuthorizedRunners: &configuration.AuthorizedRunnersControlConfig{Enabled: &on, AppliesTo: tc.scope, ForbidGithubOrGitlabHostedRunners: true},
			}}}
			pipe := &ir.NormalizedPipeline{Provider: ir.ProviderGitHub}
			capability.Annotate(pipe, &configuration.Configuration{PlumberConfig: pc})
			result := &AnalysisResult{GitHubPipeline: pipe}
			markUndeclaredRunnerScope(result, pc, configuration.ProviderGitHub)
			if got := result.NotEvaluable[controlAuthorizedRunners]; got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
		})
	}
}
