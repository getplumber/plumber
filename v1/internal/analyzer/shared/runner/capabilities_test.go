package runner

import (
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config"
)

func TestCapabilityRules(t *testing.T) {
	t.Parallel()
	one := func(source string) []GlobPattern {
		return []GlobPattern{{Source: source, Regex: "(?s)^" + source + "$"}}
	}
	folded := func(source string) []GlobPattern {
		return []GlobPattern{{Source: source, Regex: "(?i)(?s)^" + source + "$"}}
	}
	type want struct {
		rules []CapabilityRule
	}
	tests := []struct {
		name         string
		capabilities []config.Capability
		want         want
	}{
		{name: "none", want: want{[]CapabilityRule{}}},
		{
			name: "each field, the names of GitHub in any case",
			capabilities: []config.Capability{{Name: "x", Recognizers: []config.Recognizer{{
				Tool: "t", Images: []string{"i"}, GitlabIncludeTemplate: []string{"e"}, GitlabIncludeComponent: []string{"c"},
				GitlabIncludeProject: []string{"p"}, GitlabReportTypes: []string{"r"}, GitlabKeywords: []string{"k"}, Commands: []string{"m"},
				GithubActions: []string{"A"}, GithubPermissions: []string{"b"}, GithubExpressions: []string{"D"},
			}}}},
			want: want{[]CapabilityRule{{Name: "x", Recognizers: []RecognizerRule{{
				Tool: "t", Images: one("i"), Templates: one("e"), Components: one("c"), Projects: one("p"), Reports: one("r"),
				Keywords: one("k"), Actions: folded("A"), Permissions: one("b"), Expressions: folded("D"), Commands: one("m"),
			}}}}},
		},
		{
			name:         "no pattern, and no recognizer",
			capabilities: []config.Capability{{Name: "x", Recognizers: []config.Recognizer{{}}}, {Name: "y"}},
			want:         want{[]CapabilityRule{{Name: "x", Recognizers: []RecognizerRule{{}}}, {Name: "y", Recognizers: []RecognizerRule{}}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{rules: capabilityRules(tt.capabilities)})
		})
	}
}

func TestGlobPatterns(t *testing.T) {
	t.Parallel()
	type want struct {
		command bool
	}
	tests := []struct {
		tool string
		line string
		want want
	}{
		{"gitleaks", "sudo gitleaks detect", want{true}},
		{"ggshield", "ggshield iac scan ci", want{false}},
		{"vault", "vault -namespace=team kv get secret/app", want{true}},
		{"aws-secrets-manager", "aws --profile p secretsmanager get-secret-value --secret-id db", want{true}},
		{"aws-ssm-parameter-store", "aws ssm get-parameter --name /p --with-decryption", want{true}},
		{"aws-ssm-parameter-store", "aws ssm get-parameter --name /p", want{false}},
		{"gcp-secret-manager", "gcloud secrets versions access latest --secret=db", want{true}},
		{"azure-key-vault", "az keyvault secret show --name db", want{true}},
		{"1password", "export DB=$(op read op://p/db/password)", want{true}},
		{"1password", "TOKEN=`op read op://p/registry/token`", want{true}},
		{"1password", "while loop read x; do echo $x; done", want{false}},
		{"bitwarden", "TOKEN=$(bw get password registry)", want{true}},
		{"doppler", "doppler run -- ./deploy.sh", want{true}},
		{"infisical", "infisical export --env=prod", want{true}},
		{"conjur", "summon --provider summon-conjur ./deploy.sh", want{true}},
		{"kubernetes-secrets", "kubectl get secret/db -o yaml", want{true}},
		{"kubernetes-secrets", "kubectl get -n production secret db --output=json", want{true}},
		{"kubernetes-secrets", "kubectl get secretproviderclass db -o yaml", want{false}},
	}
	commands := map[string][]GlobPattern{}
	for _, c := range config.BuiltinCapabilities() {
		for _, r := range c.Recognizers {
			commands[r.Tool] = globPatterns(r.Commands)
		}
	}
	for _, tt := range tests {
		t.Run(tt.tool+" "+tt.line, func(t *testing.T) {
			t.Parallel()
			got := slices.ContainsFunc(commands[tt.tool], func(p GlobPattern) bool { return regexp.MustCompile(p.Regex).MatchString(tt.line) })
			assert.Equal(t, tt.want, want{command: got})
		})
	}
}

func TestIgnoringCase(t *testing.T) {
	t.Parallel()
	type want struct {
		patterns []GlobPattern
	}
	tests := []struct {
		name     string
		patterns []GlobPattern
		want     want
	}{
		{name: "none"},
		{name: "a glob", patterns: globPatterns([]string{"Acme/*"}), want: want{[]GlobPattern{{Source: "Acme/*", Regex: "(?i)(?s)^Acme/.*$"}}}},
		{name: "not a glob", patterns: globPatterns([]string{"[z-a]"}), want: want{[]GlobPattern{{Source: "[z-a]"}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{patterns: ignoringCase(tt.patterns)})
		})
	}
}
