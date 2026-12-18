package runner

import (
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/capability"
)

var gitlab = Dialect{
	Span:           regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%`),
	Hosted:         []string{"saas-*"},
	HostedBy:       "a GitLab.com hosted runner",
	UntaggedHosted: true,
}

var folded = Dialect{Span: regexp.MustCompile(`\$\{\{.*?\}\}`), Fold: true, Hosted: []string{"ubuntu-*"}, HostedBy: "a hosted runner"}

func TestScope(t *testing.T) {
	t.Parallel()
	type want struct {
		scope []string
	}
	tests := []struct {
		name         string
		capabilities []string
		allJobs      bool
		want         want
	}{
		{name: "the default", want: want{[]string{DefaultScope}}},
		{name: "named", capabilities: []string{"deploy"}, want: want{[]string{"deploy"}}},
		{name: "every job", allJobs: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{scope: Scope(tt.capabilities, tt.allJobs)})
		})
	}
}

func TestRuleVerdict(t *testing.T) {
	t.Parallel()
	hosted := Settings{ForbidHosted: true}
	corp := Settings{Authorized: [][]string{{"corp", "linux"}}, Forbidden: []string{"*-gpu"}}
	type want struct {
		status, reason string
	}
	tests := []struct {
		name     string
		settings Settings
		dialect  Dialect
		labels   []string
		want     want
	}{
		{name: "authorized", settings: corp, dialect: gitlab, labels: []string{"corp", "linux", "x"}},
		{name: "forbidden", settings: corp, dialect: gitlab, labels: []string{"corp", "linux", "big-gpu"}, want: want{Unauthorized, "and `big-gpu` is a forbidden label"}},
		{name: "tags keep their case", settings: corp, dialect: gitlab, labels: []string{"Corp", "Linux"}, want: want{Unauthorized, "which satisfies no authorized runner"}},
		{name: "folded labels ignore case", settings: corp, dialect: folded, labels: []string{"Corp", "Linux"}},
		{name: "folded hosted", settings: hosted, dialect: folded, labels: []string{"Ubuntu-Latest"}, want: want{Unauthorized, "which a hosted runner can pick up"}},
		{name: "folded untagged isn't hosted", settings: hosted, dialect: folded},
		{name: "untagged", settings: hosted, dialect: gitlab, want: want{Unauthorized, "which a GitLab.com hosted runner can pick up"}},
		{name: "a hosted tag", settings: hosted, dialect: gitlab, labels: []string{"saas-linux-small-amd64"}, want: want{Unauthorized, "which a GitLab.com hosted runner can pick up"}},
		{name: "a hosted tag next to a self-managed one", settings: hosted, dialect: gitlab, labels: []string{"saas-linux-small-amd64", "corp"}},
		{
			name:     "hosted even when an entry authorizes it",
			settings: Settings{Authorized: [][]string{{"saas-*"}}, ForbidHosted: true},
			dialect:  gitlab,
			labels:   []string{"saas-linux-small-amd64"},
			want:     want{Unauthorized, "which a GitLab.com hosted runner can pick up"},
		},
		{name: "a variable tag could be hosted", settings: hosted, dialect: gitlab, labels: []string{"$RUNNER"}, want: want{Unknowable, "which a GitLab.com hosted runner could pick up depending on its expressions"}},
		{name: "a percent variable could be hosted", settings: hosted, dialect: gitlab, labels: []string{"%RUNNER%"}, want: want{Unknowable, "which a GitLab.com hosted runner could pick up depending on its expressions"}},
		{name: "a variable tag that can't be hosted", settings: hosted, dialect: gitlab, labels: []string{"corp-$POOL"}},
		{name: "a variable pattern authorizes that variable as written", settings: Settings{Authorized: [][]string{{"$RUNNER"}}}, dialect: gitlab, labels: []string{"$RUNNER"}},
		{
			name:     "a wildcard doesn't match the text of a variable",
			settings: Settings{Authorized: [][]string{{"*corp*"}}},
			dialect:  gitlab,
			labels:   []string{"$CORP_RUNNER"},
			want:     want{Unknowable, "whose expressions decide whether it is an authorized runner"},
		},
		{
			name:     "a variable could hold a forbidden label",
			settings: Settings{Forbidden: []string{"*gpu*"}},
			dialect:  gitlab,
			labels:   []string{"$USE_GPU"},
			want:     want{Unknowable, "and `$USE_GPU` could hold a forbidden label"},
		},
		{
			name:     "a forbidden label beats a could-be-hosted one",
			settings: Settings{Forbidden: []string{"gpu"}, ForbidHosted: true},
			dialect:  gitlab,
			labels:   []string{"$X", "gpu"},
			want:     want{Unauthorized, "and `gpu` is a forbidden label"},
		},
		{
			name:     "the first unknown reason stays",
			settings: Settings{Forbidden: []string{"*-gpu"}, ForbidHosted: true},
			dialect:  gitlab,
			labels:   []string{"$X"},
			want:     want{Unknowable, "and `$X` could hold a forbidden label"},
		},
		{
			name:     "authorized with an unknown",
			settings: Settings{Authorized: [][]string{{"corp"}}, Forbidden: []string{"*-gpu"}},
			dialect:  gitlab,
			labels:   []string{"corp", "$X"},
			want:     want{Unknowable, "and `$X` could hold a forbidden label"},
		},
		{name: "a pattern that isn't a glob drops its entry", settings: Settings{Authorized: [][]string{{"linux", "corp["}}}, dialect: gitlab, labels: []string{"linux"}, want: want{Unauthorized, "which satisfies no authorized runner"}},
		{name: "nothing to check", dialect: gitlab, labels: []string{"x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := NewRule(tt.settings, tt.dialect)
			labels := make([]label, len(tt.labels))
			for i, l := range tt.labels {
				labels[i] = tt.dialect.label(l)
			}
			status, reason := r.verdict(labels)
			assert.Equal(t, tt.want, want{status: status, reason: reason})
		})
	}
}

func TestLabelCouldMatch(t *testing.T) {
	t.Parallel()
	type want struct {
		could bool
	}
	tests := []struct {
		label, pattern string
		want           want
	}{
		{"saas-linux", "saas-*", want{false}},
		{"$OS", "saas-*", want{true}},
		{"runs-on=$X", "saas-*", want{false}},
		{"runs-on=$X", "*-gpu", want{true}},
		{"runner-$X-prod", "runner-*-prod", want{true}},
		{"runner-$X-prod", "runner-*-staging", want{false}},
		{"runner-$X-prod", "runner-12-prod", want{true}},
		{"runner-$X-prod", "runner-prod", want{false}},
		{"pool-$P", "corp", want{false}},
		{"$P", "corp", want{true}},
		{"$P", "$Q*", want{false}},
		{"$P", `corp\*`, want{true}},
		{"$P", `a\`, want{true}},
	}
	for _, tt := range tests {
		t.Run(tt.label+" "+tt.pattern, func(t *testing.T) {
			t.Parallel()
			p := gitlab.patterns([]string{tt.pattern})
			if len(p) == 0 {
				p = []pattern{{source: tt.pattern}}
			}
			assert.Equal(t, tt.want, want{could: gitlab.label(tt.label).couldMatch(p[0])})
		})
	}
}

func TestRuleVerdicts(t *testing.T) {
	t.Parallel()
	secrets := capability.Capability{Name: "secrets_access", Tool: "vault", Evidence: capability.Commands}
	rule := NewRule(Settings{Scope: []string{"secrets_access"}, Authorized: [][]string{{"corp"}}}, gitlab)
	every := NewRule(Settings{Authorized: [][]string{{"corp"}}}, gitlab)
	type want struct {
		verdicts []Verdict
	}
	tests := []struct {
		name string
		rule Rule
		jobs []Job
		want want
	}{
		{name: "no job", rule: rule, want: want{verdicts: []Verdict{}}},
		{name: "out of scope", rule: rule, jobs: []Job{{Name: "build", Asks: []Ask{{}}}}, want: want{verdicts: []Verdict{}}},
		{
			name: "in scope, sorted by job then runner",
			rule: rule,
			jobs: []Job{
				{Name: "deploy", Capabilities: []capability.Capability{{Name: "other"}, secrets}, Asks: []Ask{
					{Labels: []string{"shared", "x"}, File: ".gitlab-ci.yml", Line: 4},
					{Labels: []string{"amd"}, Matrix: map[string]string{"OS": "amd", "A": "1"}, File: ".gitlab-ci.yml", Line: 9},
				}},
				{Name: "a", Capabilities: []capability.Capability{secrets}, Asks: []Ask{{File: "b.yml", Line: 2}, {Labels: []string{"corp"}}}},
			},
			want: want{verdicts: []Verdict{
				{Status: Unauthorized, Job: "a", File: "b.yml", Line: 2, Message: "Job `a` has the capability `secrets_access` (`vault`) and asks for no runner tag, which satisfies no authorized runner."},
				{
					Status: Unauthorized, Job: "deploy", File: ".gitlab-ci.yml", Line: 9, Runner: "amd",
					Message: "Job `deploy` has the capability `secrets_access` (`vault`) and in the matrix combination `A=1`, `OS=amd` asks for the runner label `amd`, which satisfies no authorized runner.",
				},
				{
					Status: Unauthorized, Job: "deploy", File: ".gitlab-ci.yml", Line: 4, Runner: "shared,x",
					Message: "Job `deploy` has the capability `secrets_access` (`vault`) and asks for the runner labels `shared`, `x`, which satisfies no authorized runner.",
				},
			}},
		},
		{
			name: "every job",
			rule: every,
			jobs: []Job{{Name: "build", Asks: []Ask{{Labels: []string{"$POOL"}}}}},
			want: want{verdicts: []Verdict{{
				Status: Unknowable, Job: "build", Runner: "$POOL",
				Message: "Job `build` asks for the runner label `$POOL`, whose expressions decide whether it is an authorized runner.",
			}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{verdicts: tt.rule.Verdicts(tt.jobs)})
		})
	}
}
