package capability

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/pkg/config"
)

func builtin(t *testing.T) []Compiled {
	t.Helper()
	return Compile(config.BuiltinCapabilities(), func(msg string) { t.Errorf("the built-in list warns: %s", msg) })
}

func named(found []Capability, name string) Capability {
	for _, c := range found {
		if c.Name == name {
			return c
		}
	}
	return Capability{}
}

func TestRecognizeBuiltinCommands(t *testing.T) {
	t.Parallel()
	type want struct {
		capability Capability
	}
	tests := []struct {
		name    string
		scripts []string
		want    want
	}{
		{name: "sudo", scripts: []string{"sudo -u ci gitleaks detect"}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "npx", scripts: []string{"npx @gitleaks/gitleaks detect"}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "module", scripts: []string{"python -m detect_secrets scan"}, want: want{Capability{"secret_detection", "detect-secrets", Commands}}},
		{name: "hook", scripts: []string{"detect-secrets-hook --baseline x"}, want: want{Capability{"secret_detection", "detect-secrets", Commands}}},
		{name: "timeout", scripts: []string{"timeout 300 trufflehog filesystem ."}, want: want{Capability{"secret_detection", "trufflehog", Commands}}},
		{name: "block", scripts: []string{"echo start\ngitleaks detect --no-git\n"}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "sh -c", scripts: []string{`sh -c "gitleaks detect"`}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "pipe", scripts: []string{"cat x | detect-secrets scan"}, want: want{Capability{"secret_detection", "detect-secrets", Commands}}},
		{name: "env", scripts: []string{"env GITLEAKS_CONFIG=.gl.toml gitleaks detect"}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "before and after", scripts: []string{"make build", "betterleaks dir ."}, want: want{Capability{"secret_detection", "betterleaks", Commands}}},
		{name: "comment", scripts: []string{"# gitleaks detect"}},
		{name: "trailing comment", scripts: []string{"echo done # gitleaks"}},
		{name: "quoted hash", scripts: []string{`echo "a # b" && gitleaks detect`}, want: want{Capability{"secret_detection", "gitleaks", Commands}}},
		{name: "ggshield iac", scripts: []string{"ggshield iac scan ci"}},
		{name: "ggshield secret", scripts: []string{"ggshield secret scan ci"}, want: want{Capability{"secret_detection", "ggshield", Commands}}},
		{name: "ggshield legacy", scripts: []string{"ggshield scan ci"}, want: want{Capability{"secret_detection", "ggshield", Commands}}},
		{name: "none", scripts: []string{"make test"}},
	}
	decls := builtin(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := Recognize(decls, &Subjects{Lines: Lines(tt.scripts)})
			assert.Equal(t, tt.want, want{capability: named(got, "secret_detection")})
		})
	}
}

func TestRecognizeSecretsAccess(t *testing.T) {
	t.Parallel()
	type want struct {
		tool, evidence string
	}
	tests := []struct {
		name     string
		subjects Subjects
		want     want
	}{
		{name: "secrets:", subjects: Subjects{Keywords: []string{"script", "secrets"}}, want: want{"gitlab-secrets", GitlabKeywords}},
		{name: "id_tokens:", subjects: Subjects{Keywords: []string{"id_tokens", "script"}}, want: want{"oidc", GitlabKeywords}},
		{name: "tags:", subjects: Subjects{Keywords: []string{"script", "tags"}}},
		{name: "op read", subjects: Subjects{Lines: []string{"export DB=$(op read op://Production/db/password)"}}, want: want{"1password", Commands}},
		{name: "op item get", subjects: Subjects{Lines: []string{"op item get deploy-key --fields password"}}, want: want{"1password", Commands}},
		{name: "op run", subjects: Subjects{Lines: []string{"op run --env-file=.env -- ./deploy.sh"}}, want: want{"1password", Commands}},
		{name: "bws", subjects: Subjects{Lines: []string{"bws secret get 7a3c0e1d-0000-0000-0000-000000000000"}}, want: want{"bitwarden", Commands}},
		{name: "bw", subjects: Subjects{Lines: []string{"TOKEN=$(bw get password registry)"}}, want: want{"bitwarden", Commands}},
		{name: "doppler get", subjects: Subjects{Lines: []string{"doppler secrets get DB_URL --plain"}}, want: want{"doppler", Commands}},
		{name: "doppler run", subjects: Subjects{Lines: []string{"doppler run -- ./deploy.sh"}}, want: want{"doppler", Commands}},
		{name: "infisical get", subjects: Subjects{Lines: []string{"infisical secrets get DB_URL --plain"}}, want: want{"infisical", Commands}},
		{name: "infisical run", subjects: Subjects{Lines: []string{"infisical run --env=prod -- ./deploy.sh"}}, want: want{"infisical", Commands}},
		{name: "conjur", subjects: Subjects{Lines: []string{"conjur variable get -i prod/db/password"}}, want: want{"conjur", Commands}},
		{name: "summon", subjects: Subjects{Lines: []string{"summon --provider summon-conjur ./deploy.sh"}}, want: want{"conjur", Commands}},
		{name: "op in backticks", subjects: Subjects{Lines: []string{"TOKEN=`op read op://Production/registry/token`"}}, want: want{"1password", Commands}},
		{name: "bw in backticks", subjects: Subjects{Lines: []string{"TOKEN=`bw get password registry`"}}, want: want{"bitwarden", Commands}},
		{name: "summon in backticks", subjects: Subjects{Lines: []string{"OUT=`summon ./print-env.sh`"}}, want: want{"conjur", Commands}},
		{
			name:     "ssm with decryption",
			subjects: Subjects{Lines: []string{"aws ssm get-parameter --name /prod/db/password --with-decryption --query Parameter.Value"}},
			want:     want{"aws-ssm-parameter-store", Commands},
		},
		{
			name:     "ssm by path",
			subjects: Subjects{Lines: []string{"aws ssm get-parameters-by-path --path /prod --recursive --with-decryption"}},
			want:     want{"aws-ssm-parameter-store", Commands},
		},
		{name: "ssm without decryption", subjects: Subjects{Lines: []string{"aws ssm get-parameter --name /prod/app/region"}}},
		{name: "kubectl", subjects: Subjects{Lines: []string{"kubectl get secret db-credentials -o jsonpath='{.data.password}'"}}, want: want{"kubernetes-secrets", Commands}},
		{name: "kubectl -n", subjects: Subjects{Lines: []string{"kubectl -n production get secret db -o yaml"}}, want: want{"kubernetes-secrets", Commands}},
		{name: "kubectl get -n", subjects: Subjects{Lines: []string{"kubectl get -n production secret db --output=json"}}, want: want{"kubernetes-secrets", Commands}},
		{name: "kubectl all", subjects: Subjects{Lines: []string{"kubectl get secrets -A -o yaml"}}, want: want{"kubernetes-secrets", Commands}},
		{name: "kubectl list", subjects: Subjects{Lines: []string{"kubectl get secrets -A"}}},
		{name: "kubectl CSI", subjects: Subjects{Lines: []string{"kubectl get secretproviderclass vault-db"}}},
		{name: "vault kv", subjects: Subjects{Lines: []string{"vault -namespace=team kv get -field=token secret/data/app"}}, want: want{"vault", Commands}},
		{name: "vault read", subjects: Subjects{Lines: []string{"vault -namespace=team read -field=value secret/app"}}, want: want{"vault", Commands}},
		{
			name:     "ssm with a region",
			subjects: Subjects{Lines: []string{"aws --region eu-west-1 ssm get-parameter --name /prod/db --with-decryption"}},
			want:     want{"aws-ssm-parameter-store", Commands},
		},
		{name: "secrets manager", subjects: Subjects{Lines: []string{"aws --profile prod secretsmanager get-secret-value --secret-id db"}}, want: want{"aws-secrets-manager", Commands}},
		{name: "gcloud", subjects: Subjects{Lines: []string{"gcloud --project prod secrets versions access latest --secret=db"}}, want: want{"gcp-secret-manager", Commands}},
		{name: "az", subjects: Subjects{Lines: []string{"az --subscription prod keyvault secret show --vault-name kv --name db"}}, want: want{"azure-key-vault", Commands}},
		{name: "a loop", subjects: Subjects{Lines: []string{"while loop read x; do echo $x; done"}}},
		{name: "a wrapper script", subjects: Subjects{Lines: []string{"./deploy.sh"}, Wrapped: func() []string { return []string{"vault kv get secret/app"} }}, want: want{"vault", WrapperScript}},
	}
	decls := builtin(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := named(Recognize(decls, &tt.subjects), "secrets_access")
			assert.Equal(t, tt.want, want{tool: c.Tool, evidence: c.Evidence})
		})
	}
}

func TestRecognize(t *testing.T) {
	t.Parallel()
	decls := []config.Capability{
		{Name: "scan", Recognizers: []config.Recognizer{
			{Tool: "img", Images: []string{"docker.io/zricethezav/gitleaks"}},
			{Tool: "tpl", GitlabIncludeTemplate: []string{"Jobs/Secret-Detection*"}},
			{Tool: "cmp", GitlabIncludeComponent: []string{"*/secret-detection/*"}},
			{Tool: "prj", GitlabIncludeProject: []string{"security/*"}},
			{Tool: "rpt", GitlabReportTypes: []string{"secret_detection"}},
			{GithubActions: []string{"Org/Action*"}},
			{Tool: "perm", GithubPermissions: []string{"id-token:write"}},
			{Tool: "expr", GithubExpressions: []string{"Secrets.*"}},
		}},
		{Name: "other", Recognizers: []config.Recognizer{{Commands: []string{"make *"}}}},
	}
	type want struct {
		found []Capability
	}
	tests := []struct {
		name     string
		subjects Subjects
		want     want
	}{
		{name: "nothing", want: want{}},
		{name: "an image", subjects: Subjects{Images: []string{"docker.io/zricethezav/gitleaks"}}, want: want{[]Capability{{"scan", "img", Images}}}},
		{name: "a template", subjects: Subjects{Templates: []string{"Jobs/Secret-Detection.gitlab-ci.yml"}}, want: want{[]Capability{{"scan", "tpl", GitlabIncludeTemplate}}}},
		{
			name:     "a component",
			subjects: Subjects{Components: []string{"gitlab.com/components/secret-detection/secret-detection"}},
			want:     want{[]Capability{{"scan", "cmp", GitlabIncludeComponent}}},
		},
		{name: "a project", subjects: Subjects{Projects: []string{"security/ci"}}, want: want{[]Capability{{"scan", "prj", GitlabIncludeProject}}}},
		{name: "a report", subjects: Subjects{Reports: []string{"secret_detection"}}, want: want{[]Capability{{"scan", "rpt", GitlabReportTypes}}}},
		{name: "an action, the tool is the pattern", subjects: Subjects{Actions: []string{"org/action@v1"}}, want: want{[]Capability{{"scan", "org/action*", GithubActions}}}},
		{name: "a permission", subjects: Subjects{Permissions: []string{"id-token:write"}}, want: want{[]Capability{{"scan", "perm", GithubPermissions}}}},
		{name: "an expression", subjects: Subjects{Expressions: []string{"secrets.token"}}, want: want{[]Capability{{"scan", "expr", GithubExpressions}}}},
		{
			name:     "two capabilities, the first recognizer that matches",
			subjects: Subjects{Images: []string{"docker.io/zricethezav/gitleaks"}, Reports: []string{"secret_detection"}, Lines: []string{"make all"}},
			want:     want{[]Capability{{"scan", "img", Images}, {"other", "make *", Commands}}},
		},
		{name: "no wrapper", subjects: Subjects{Lines: []string{"./x.sh"}}, want: want{}},
	}
	decls2 := Compile(decls, func(msg string) { t.Errorf("warns: %s", msg) })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{found: Recognize(decls2, &tt.subjects)})
		})
	}
}

func TestCompile(t *testing.T) {
	t.Parallel()
	type want struct {
		warnings []string
		found    []Capability
	}
	tests := []struct {
		name  string
		decls []config.Capability
		want  want
	}{
		{
			name:  "a pattern that isn't a glob is skipped",
			decls: []config.Capability{{Name: "x", Recognizers: []config.Recognizer{{Tool: "t", Commands: []string{"[a", "make *"}}}}},
			want: want{
				warnings: []string{`capability "x": recognizer "t": commands pattern "[a" isn't a valid glob, so it's skipped: unclosed character class`},
				found:    []Capability{{"x", "t", Commands}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var warnings []string
			decls := Compile(tt.decls, func(msg string) { warnings = append(warnings, msg) })
			found := Recognize(decls, &Subjects{Lines: []string{"make all"}})
			assert.Equal(t, tt.want, want{warnings: warnings, found: found})
		})
	}
}
