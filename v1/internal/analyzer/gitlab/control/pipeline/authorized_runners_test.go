package pipeline

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

const ciPath = ".gitlab-ci.yml"

func ciOf(t *testing.T, main string, includes ...model.Source) *model.Config {
	t.Helper()
	c, err := model.Build(model.Decode(ciPath, []byte(main)), includes)
	require.NoError(t, err)
	return c
}

func included(kind, location, project string) model.Source {
	s := model.Decode("included.yml", []byte("scan:\n  script: x\n"))
	s.Origin = model.Origin{Kind: kind, Location: location, Project: project}
	return s
}

func TestAuthorizedRunners(t *testing.T) {
	t.Parallel()
	type want struct {
		needs []check.Need
	}
	tests := []struct {
		name string
		cfg  configgitlab.AuthorizedRunners
		want want
	}{
		{name: "the capabilities read the scripts", want: want{needs: []check.Need{need.Pipeline, need.Scripts}}},
		{
			name: "every job in scope: no script to read",
			cfg:  configgitlab.AuthorizedRunners{AppliesTo: configgitlab.RunnerScope{AllJobs: true}},
			want: want{needs: []check.Need{need.Pipeline}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := AuthorizedRunners(tt.cfg, nil)
			assert.Equal(t, "authorized_runners", ck.Name)
			assert.Equal(t, "gitlab.pipeline.authorized_runners", ck.Policy)
			assert.Equal(t, tt.want, want{needs: ck.Needs})
			doc := &document.Document{CI: &model.Config{}}
			got, err := ck.Input(doc)
			require.NoError(t, err)
			assert.Equal(t, authorizedRunnersOf(doc, tt.cfg, nil), got)
		})
	}
}

func TestAuthorizedRunnersOf(t *testing.T) {
	t.Parallel()
	const settings = `{"applies_to": {"capabilities": [], "all_jobs": true}, "authorized_runners": [], "forbidden_labels": [],
		"forbid_github_or_gitlab_hosted_runners": false}`
	tests := []struct {
		name string
		doc  *document.Document
		want string
	}{
		{
			name: "the host, the scripts and every job, triggers too",
			doc: &document.Document{
				Host: "GitLab.com", Scripts: map[string][]string{"a.sh": {"make"}},
				CI: ciOf(t, "bridge:\n  trigger: g/p\nbuild:\n  tags: [corp]\n  script: ./a.sh\n"),
			},
			want: `{"host": "gitlab.com", "scripts": {"a.sh": ["make"]}, "config": ` + settings + `, "jobs": [
				{"name": "bridge", "file": ".gitlab-ci.yml", "line": 1, "trigger": true, "requests": [{"tags": [], "matrix": {}}],
					"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
					"gitlab_report_types": [], "gitlab_keywords": ["trigger"], "commands": [], "scripts": []},
				{"name": "build", "file": ".gitlab-ci.yml", "line": 4, "trigger": false,
					"requests": [{"tags": [{"text": "corp", "variable": false, "values": ["corp"], "prefix": "corp", "suffix": "corp"}], "matrix": {}}],
					"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
					"gitlab_report_types": [], "gitlab_keywords": ["script", "tags"], "commands": ["./a.sh"], "scripts": ["a.sh"]}
			]}`,
		},
		{name: "no job", doc: &document.Document{CI: &model.Config{}}, want: `{"host": "", "jobs": [], "scripts": {}, "config": ` + settings + `}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := configgitlab.AuthorizedRunners{AppliesTo: configgitlab.RunnerScope{AllJobs: true}}
			data, err := json.Marshal(authorizedRunnersOf(tt.doc, cfg, nil))
			require.NoError(t, err)
			var got map[string]any
			require.NoError(t, json.Unmarshal(data, &got))
			settings, ok := got["config"].(map[string]any)
			require.True(t, ok)
			delete(settings, "capabilities")
			data, err = json.Marshal(got)
			require.NoError(t, err)
			assert.JSONEq(t, tt.want, string(data))
		})
	}
}

func TestRunnerSettings(t *testing.T) {
	t.Parallel()
	type want struct {
		scope        runnerScope
		labels       [][]string
		forbidden    []string
		hosted       bool
		capabilities []string
	}
	deploy := config.Capability{Name: "deploy", Recognizers: []config.Recognizer{{Tool: "helm", Commands: []string{"helm *"}}}}
	tests := []struct {
		name     string
		cfg      configgitlab.AuthorizedRunners
		declared []config.Capability
		want     want
	}{
		{
			name: "the jobs that read secrets by default",
			want: want{scope: runnerScope{Capabilities: []string{"secrets_access"}}, capabilities: []string{"secret_detection", "secrets_access"}},
		},
		{
			name: "every job",
			cfg:  configgitlab.AuthorizedRunners{AppliesTo: configgitlab.RunnerScope{AllJobs: true}},
			want: want{scope: runnerScope{Capabilities: []string{}, AllJobs: true}, capabilities: []string{"secret_detection", "secrets_access"}},
		},
		{
			name: "every setting, a declared capability first",
			cfg: configgitlab.AuthorizedRunners{
				AppliesTo:                         configgitlab.RunnerScope{Capabilities: []string{"deploy"}},
				AuthorizedRunners:                 []configgitlab.AuthorizedRunner{{Labels: []string{"corp", "linux"}}, {Labels: []string{"mac"}}},
				ForbiddenLabels:                   []string{"*-gpu"},
				ForbidGithubOrGitlabHostedRunners: true,
			},
			declared: []config.Capability{deploy},
			want: want{
				scope:  runnerScope{Capabilities: []string{"deploy"}},
				labels: [][]string{{"corp", "linux"}, {"mac"}}, forbidden: []string{"*-gpu"}, hosted: true,
				capabilities: []string{"deploy", "secret_detection", "secrets_access"},
			},
		},
	}
	sources := func(patterns []labelPattern) []string {
		var out []string
		for _, p := range patterns {
			out = append(out, p.Source)
		}
		return out
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := runnerSettings(tt.cfg, tt.declared)
			got := want{scope: s.AppliesTo, forbidden: sources(s.ForbiddenLabels), hosted: s.ForbidHosted}
			for _, entry := range s.AuthorizedRunners {
				got.labels = append(got.labels, sources(entry.Labels))
			}
			for _, c := range s.Capabilities {
				got.capabilities = append(got.capabilities, c.Name)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCapabilityRuleOf(t *testing.T) {
	t.Parallel()
	one := func(source string) []globPattern {
		return []globPattern{{Source: source, Regex: "(?s)^" + source + "$"}}
	}
	none := []globPattern{}
	type want struct {
		rule capabilityRule
	}
	tests := []struct {
		name       string
		capability config.Capability
		want       want
	}{
		{
			name: "each field of GitLab, and none of GitHub",
			capability: config.Capability{Name: "x", Recognizers: []config.Recognizer{{
				Tool: "t", Images: []string{"i"}, GitlabIncludeTemplate: []string{"e"}, GitlabIncludeComponent: []string{"c"},
				GitlabIncludeProject: []string{"p"}, GitlabReportTypes: []string{"r"}, GitlabKeywords: []string{"k"}, Commands: []string{"m"},
				GithubActions: []string{"a"}, GithubPermissions: []string{"b"}, GithubExpressions: []string{"d"},
			}}},
			want: want{capabilityRule{Name: "x", Recognizers: []recognizerRule{{
				Tool: "t", Images: one("i"), Templates: one("e"), Components: one("c"), Projects: one("p"),
				Reports: one("r"), Keywords: one("k"), Commands: one("m"),
			}}}},
		},
		{
			name:       "no pattern",
			capability: config.Capability{Name: "x", Recognizers: []config.Recognizer{{}}},
			want: want{capabilityRule{Name: "x", Recognizers: []recognizerRule{{
				Images: none, Templates: none, Components: none, Projects: none, Reports: none, Keywords: none, Commands: none,
			}}}},
		},
		{name: "no recognizer", capability: config.Capability{Name: "x"}, want: want{capabilityRule{Name: "x", Recognizers: []recognizerRule{}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{rule: capabilityRuleOf(tt.capability)})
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
	commands := map[string][]globPattern{}
	for _, c := range config.BuiltinCapabilities() {
		for _, r := range c.Recognizers {
			commands[r.Tool] = globPatterns(r.Commands)
		}
	}
	for _, tt := range tests {
		t.Run(tt.tool+" "+tt.line, func(t *testing.T) {
			t.Parallel()
			got := slices.ContainsFunc(commands[tt.tool], func(p globPattern) bool { return regexp.MustCompile(p.Regex).MatchString(tt.line) })
			assert.Equal(t, tt.want, want{command: got})
		})
	}
}

func TestGlobPatternOf(t *testing.T) {
	t.Parallel()
	type want struct {
		refused     bool
		matches     []string
		doesntMatch []string
	}
	tests := []struct {
		glob string
		want want
	}{
		{"*gitleaks*", want{matches: []string{"gitleaks detect", "docker.io/zricethezav/gitleaks", "a\ngitleaks"}, doesntMatch: []string{"GITLEAKS"}}},
		{"gitleaks", want{matches: []string{"gitleaks"}, doesntMatch: []string{"gitleaks detect", "run gitleaks", "gitleaks\n"}}},
		{"*", want{matches: []string{"", "a/b", ".x"}}},
		{"", want{matches: []string{""}, doesntMatch: []string{"a"}}},
		{"a?c", want{matches: []string{"abc", "a/c", "aéc"}, doesntMatch: []string{"ac", "abbc"}}},
		{"[a-cx-z]", want{matches: []string{"b", "y"}, doesntMatch: []string{"m", "B"}}},
		{"[!a]b", want{matches: []string{"cb"}, doesntMatch: []string{"ab"}}},
		{"[^a]b", want{matches: []string{"cb"}, doesntMatch: []string{"ab"}}},
		{"[]a]", want{matches: []string{"]", "a"}, doesntMatch: []string{"b"}}},
		{"[a-]", want{matches: []string{"-", "a"}}},
		{`\*`, want{matches: []string{"*"}, doesntMatch: []string{"a"}}},
		{`a\\b`, want{matches: []string{`a\b`}}},
		{"${RUNNER_TAG}", want{matches: []string{"${RUNNER_TAG}"}, doesntMatch: []string{"$RUNNER_TAG"}}},
		{"{a,b}", want{matches: []string{"{a,b}"}, doesntMatch: []string{"a"}}},
		{"*.corp", want{matches: []string{"x.corp"}, doesntMatch: []string{"x-corp"}}},
		{"[ab", want{matches: []string{"[ab"}, doesntMatch: []string{"a"}}},
		{"[[:alpha:]]", want{matches: []string{"a"}, doesntMatch: []string{"1", ":]"}}},
		{`[\]]`, want{matches: []string{"]"}, doesntMatch: []string{`\`, `\]`}}},
		{"[z-a]", want{refused: true}},
		{`a\`, want{refused: true}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			got := globPatternOf(tt.glob)
			assert.Equal(t, tt.glob, got.Source)
			assert.Equal(t, tt.want.refused, got.Regex == "")
			if tt.want.refused {
				return
			}
			re, err := regexp.Compile(got.Regex)
			require.NoError(t, err)
			for _, s := range tt.want.matches {
				assert.True(t, re.MatchString(s), "%q", s)
			}
			for _, s := range tt.want.doesntMatch {
				assert.False(t, re.MatchString(s), "%q", s)
			}
		})
	}
}

func TestLabelPatterns(t *testing.T) {
	t.Parallel()
	type want struct {
		prefix, suffix    string
		literal, variable bool
	}
	tests := []struct {
		glob string
		want want
	}{
		{"corp", want{prefix: "corp", suffix: "corp", literal: true}},
		{"saas-*", want{prefix: "saas-"}},
		{"runner-*-?-prod", want{prefix: "runner-", suffix: "-prod"}},
		{"a[bc]d", want{prefix: "a", suffix: "d"}},
		{"$Q*", want{prefix: "$Q", variable: true}},
		{"${RUNNER}", want{prefix: "${RUNNER}", suffix: "${RUNNER}", literal: true, variable: true}},
		{"%RUNNER%", want{prefix: "%RUNNER%", suffix: "%RUNNER%", literal: true, variable: true}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			got := labelPatterns([]string{tt.glob})
			require.Len(t, got, 1)
			assert.Equal(t, globPatternOf(tt.glob), got[0].globPattern)
			assert.Equal(t, tt.want, want{prefix: got[0].Prefix, suffix: got[0].Suffix, literal: got[0].Literal, variable: got[0].Variable})
		})
	}
}

func TestLiteralEnds(t *testing.T) {
	t.Parallel()
	type want struct {
		prefix, suffix string
		literal        bool
	}
	tests := []struct {
		glob string
		want want
	}{
		{"corp", want{"corp", "corp", true}},
		{"", want{"", "", true}},
		{"*-gpu", want{"", "-gpu", false}},
		{`corp\*`, want{"corp", "", false}},
		{`a\bc`, want{"a", "c", false}},
		{`a\éc`, want{"a", "c", false}},
		{`a\`, want{"a", "", false}},
		{"a[b", want{"a[b", "a[b", true}},
		{"a]b[c", want{"a]b[c", "a]b[c", true}},
		{"*a[b", want{"", "a[b", false}},
	}
	for _, tt := range tests {
		t.Run(tt.glob, func(t *testing.T) {
			t.Parallel()
			prefix, suffix, literal := literalEnds(tt.glob)
			assert.Equal(t, tt.want, want{prefix, suffix, literal})
		})
	}
}

func TestRunnerJobOf(t *testing.T) {
	t.Parallel()
	type want struct {
		images, templates, components, projects []string
		reports, keywords, commands, scripts    []string
		line                                    int
	}
	none := []string{}
	x := []string{"x"}
	script := []string{"script"}
	tests := []struct {
		name     string
		ci       string
		includes []model.Source
		job      string
		want     want
	}{
		{
			name: "the default image, a container run, a report and scripts",
			ci:   "image: alpine:3\na:\n  script: [\"docker run --rm ghcr.io/x/y:1 z # c\", \"./a.sh && ./b.sh\"]\n  artifacts: {reports: {sast: s}}\n",
			job:  "a",
			want: want{
				images: []string{"docker.io/alpine", "ghcr.io/x/y"}, templates: none, components: none, projects: none,
				reports: []string{"sast"}, keywords: []string{"artifacts", "script"},
				commands: []string{"docker run --rm ghcr.io/x/y:1 z", "./a.sh && ./b.sh"}, scripts: []string{"a.sh", "b.sh"}, line: 2,
			},
		},
		{
			name: "no default image, and the line of the first tag",
			ci:   "image: alpine\na:\n  inherit: {default: false}\n  script: x\n  tags:\n    - corp\n    - linux\n",
			job:  "a",
			want: want{images: none, templates: none, components: none, projects: none, reports: none, keywords: []string{"inherit", "script", "tags"}, commands: x, scripts: none, line: 6},
		},
		{
			name:     "a template",
			ci:       "include:\n  - template: Jobs/Secret-Detection.gitlab-ci.yml\n",
			includes: []model.Source{included("template", "Jobs/Secret-Detection.gitlab-ci.yml", "")},
			job:      "scan",
			want:     want{images: none, templates: []string{"Jobs/Secret-Detection.gitlab-ci.yml"}, components: none, projects: none, reports: none, keywords: script, commands: x, scripts: none, line: 1},
		},
		{
			name:     "a component, without its version",
			ci:       "include:\n  - component: gitlab.com/c/sd/sd@1.0\n",
			includes: []model.Source{included("component", "gitlab.com/c/sd/sd@1.0", "")},
			job:      "scan",
			want:     want{images: none, templates: none, components: []string{"gitlab.com/c/sd/sd"}, projects: none, reports: none, keywords: script, commands: x, scripts: none, line: 1},
		},
		{
			name:     "a project",
			ci:       "include:\n  - project: sec/ci\n    file: ci.yml\n",
			includes: []model.Source{included("project", "ci.yml", "sec/ci")},
			job:      "scan",
			want:     want{images: none, templates: none, components: none, projects: []string{"sec/ci"}, reports: none, keywords: script, commands: x, scripts: none, line: 1},
		},
		{
			name:     "a project with no project",
			ci:       "include:\n  - project: sec/ci\n    file: ci.yml\n",
			includes: []model.Source{included("project", "ci.yml", "")},
			job:      "scan",
			want:     want{images: none, templates: none, components: none, projects: none, reports: none, keywords: script, commands: x, scripts: none, line: 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ci := ciOf(t, tt.ci, tt.includes...)
			i := slices.IndexFunc(ci.Jobs, func(j model.Job) bool { return j.Name == tt.job })
			require.GreaterOrEqual(t, i, 0)
			got := runnerJobOf(ci, ci.Jobs[i])
			assert.Equal(t, tt.want, want{
				images: got.Images, templates: got.Templates, components: got.Components, projects: got.Projects,
				reports: got.Reports, keywords: got.Keywords, commands: got.Commands, scripts: got.Scripts, line: got.Line,
			})
		})
	}
}

func TestRunnerRequests(t *testing.T) {
	t.Parallel()
	type request struct {
		tags   []string
		matrix map[string]string
	}
	type want struct {
		requests []request
	}
	unset := map[string]string{}
	tests := []struct {
		name string
		ci   string
		want want
	}{
		{name: "untagged", ci: "a:\n  script: x\n", want: want{[]request{{matrix: unset}}}},
		{name: "tagged", ci: "a:\n  script: x\n  tags: [corp, linux]\n", want: want{[]request{{[]string{"corp", "linux"}, unset}}}},
		{
			name: "a matrix the tags read, each combination once",
			ci:   "a:\n  tags: [\"${POOL}-$OS\", x]\n  parallel:\n    matrix:\n      - {POOL: b, OS: linux}\n      - {POOL: a, OS: linux}\n      - {POOL: a, OS: linux, N: 1}\n",
			want: want{[]request{
				{[]string{"b-linux", "x"}, map[string]string{"OS": "linux", "POOL": "b"}},
				{[]string{"a-linux", "x"}, map[string]string{"OS": "linux", "POOL": "a"}},
			}},
		},
		{
			name: "a matrix the tags read in part",
			ci:   "a:\n  tags: [\"$POOL-$ZONE\"]\n  parallel:\n    matrix:\n      - {POOL: a}\n",
			want: want{[]request{{[]string{"a-$ZONE"}, map[string]string{"POOL": "a"}}}},
		},
		{
			name: "a combination that leaves the tag as it is",
			ci:   "a:\n  tags: [$POOL]\n  parallel:\n    matrix:\n      - {POOL: a}\n      - {OS: x}\n",
			want: want{[]request{{[]string{"a"}, map[string]string{"POOL": "a"}}, {[]string{"$POOL"}, unset}}},
		},
		{
			name: "a matrix the tags don't read",
			ci:   "a:\n  tags: [corp]\n  parallel:\n    matrix:\n      - {POOL: a}\n",
			want: want{[]request{{[]string{"corp"}, unset}}},
		},
		{
			name: "too many combinations",
			ci:   "a:\n  tags: [\"$N\"]\n  parallel:\n    matrix:\n      - N: [" + numbers(maxCombinations+1) + "]\n",
			want: want{[]request{{[]string{"$N"}, unset}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			for _, r := range runnerRequests(ciOf(t, tt.ci).Runs("a")) {
				var tags []string
				for _, tag := range r.Tags {
					tags = append(tags, tag.Text)
				}
				got.requests = append(got.requests, request{tags, r.Matrix})
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCombinations(t *testing.T) {
	t.Parallel()
	matrix := func(n int) []map[string]string {
		var out []map[string]string
		for i := range n {
			out = append(out, map[string]string{"N": strconv.Itoa(i)})
		}
		return out
	}
	type want struct {
		requests int
	}
	tests := []struct {
		name   string
		tags   []string
		matrix []map[string]string
		want   want
	}{
		{name: "at the limit", tags: []string{"$N"}, matrix: matrix(maxCombinations), want: want{maxCombinations}},
		{name: "over the limit", tags: []string{"$N"}, matrix: matrix(maxCombinations + 1)},
		{name: "over the limit, on the same tags", tags: []string{"$N"}, matrix: append(matrix(maxCombinations), matrix(3)...), want: want{maxCombinations}},
		{name: "no tag", matrix: matrix(2)},
		{name: "no matrix", tags: []string{"$N"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{requests: len(combinations(tt.tags, tt.matrix))})
		})
	}
}

func TestExpand(t *testing.T) {
	t.Parallel()
	type want struct {
		values []string
		used   map[string]string
	}
	tests := []struct {
		name string
		tags []string
		want want
	}{
		{name: "each way to write a variable", tags: []string{"$A", "x-${A}", "%A%"}, want: want{[]string{"1", "x-1", "1"}, map[string]string{"A": "1"}}},
		{name: "a variable the combination doesn't set", tags: []string{"$C-$B"}, want: want{[]string{"$C-2"}, map[string]string{"B": "2"}}},
		{name: "no variable", tags: []string{"corp"}, want: want{[]string{"corp"}, map[string]string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			values, used := expand(tt.tags, map[string]string{"A": "1", "B": "2"})
			assert.Equal(t, tt.want, want{values, used})
		})
	}
}

func TestRunnerTags(t *testing.T) {
	t.Parallel()
	type want struct {
		tags []runnerTag
	}
	tests := []struct {
		name string
		tags []string
		want want
	}{
		{name: "none", want: want{[]runnerTag{}}},
		{name: "fixed", tags: []string{"corp"}, want: want{[]runnerTag{{Text: "corp", Values: []string{"corp"}, Prefix: "corp", Suffix: "corp"}}}},
		{name: "a variable", tags: []string{"$P"}, want: want{[]runnerTag{{Text: "$P", Variable: true, Values: []string{"", "\x00\x00"}}}}},
		{
			name: "text around two variables",
			tags: []string{"a-${P}-b-%Q%-c"},
			want: want{[]runnerTag{{Text: "a-${P}-b-%Q%-c", Variable: true, Values: []string{"a--b--c", "a-\x00\x00-b-\x00\x00-c"}, Prefix: "a-", Suffix: "-c"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{tags: runnerTags(tt.tags)})
		})
	}
}

func numbers(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return strings.Join(items, ", ")
}
