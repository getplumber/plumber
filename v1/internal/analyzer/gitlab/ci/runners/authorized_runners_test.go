package runners

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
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
		needs   []check.Need
		notices []check.OfflineNotice
	}
	tests := []struct {
		name string
		cfg  setting.AuthorizedRunners
		want want
	}{
		{name: "the capabilities read the scripts", want: want{needs: []check.Need{need.Pipeline, need.Includes, check.Optional(need.Project), check.Optional(need.VariableValues), need.Scripts}}},
		{
			name: "every job in scope: no script to read",
			cfg:  setting.AuthorizedRunners{AppliesTo: setting.RunnerScope{AllJobs: true}},
			want: want{needs: []check.Need{need.Pipeline, need.Includes, check.Optional(need.Project)}},
		},
		{
			name: "hosted runners forbidden: the host isn't known offline",
			cfg:  setting.AuthorizedRunners{AppliesTo: setting.RunnerScope{AllJobs: true}, ForbidGithubOrGitlabHostedRunners: true},
			want: want{
				needs:   []check.Need{need.Pipeline, need.Includes, check.Optional(need.Project)},
				notices: []check.OfflineNotice{{Text: "the GitLab host isn't known without CI_SERVER_FQDN, so forbid_github_or_gitlab_hosted_runners doesn't flag the GitLab.com hosted runners", Unless: []string{"CI_SERVER_FQDN"}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := AuthorizedRunners(tt.cfg, nil)
			assert.Equal(t, "authorized_runners", ck.Name)
			assert.Equal(t, "gitlab.ci.runners.authorized_runners", ck.Policy)
			assert.Equal(t, tt.want, want{needs: ck.Needs, notices: ck.OfflineNotices})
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
				Project: &model.Project{Host: "gitlab.com"}, Scripts: map[string][]string{"a.sh": {"make"}},
				CI: ciOf(t, "bridge:\n  trigger: g/p\nbuild:\n  tags: [corp]\n  script: ./a.sh\n"),
			},
			want: `{"host": "gitlab.com", "scripts": {"a.sh": ["make"]}, "config": ` + settings + `, "jobs": [
				{"name": "bridge", "file": ".gitlab-ci.yml", "line": 1, "trigger": true, "tags_resolved": true, "requests": [{"labels": [], "written": [], "matrix": {}}],
					"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
					"gitlab_report_types": [], "gitlab_keywords": ["trigger"], "commands": [], "scripts": []},
				{"name": "build", "file": ".gitlab-ci.yml", "line": 4, "trigger": false, "tags_resolved": true,
					"requests": [{"labels": [{"text": "corp", "match": "corp", "variable": false, "prefix": "corp", "suffix": "corp"}], "written": [], "matrix": {}}],
					"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
					"gitlab_report_types": [], "gitlab_keywords": ["script", "tags"], "commands": ["./a.sh"], "scripts": ["a.sh"]}
			]}`,
		},
		{
			name: "a job no file says where it comes from: the CI file",
			doc:  &document.Document{CI: &model.Config{Plumber: model.ConfigFacts{Path: "ci.yml"}, Jobs: []model.Job{{Name: "build"}}}},
			want: `{"host": "", "scripts": {}, "config": ` + settings + `, "jobs": [
				{"name": "build", "file": "ci.yml", "line": 0, "trigger": false, "tags_resolved": true, "requests": [{"labels": [], "written": [], "matrix": {}}],
					"images": [], "gitlab_include_template": [], "gitlab_include_component": [], "gitlab_include_project": [],
					"gitlab_report_types": [], "gitlab_keywords": [], "commands": [], "scripts": []}
			]}`,
		},
		{name: "no job", doc: &document.Document{CI: &model.Config{}}, want: `{"host": "", "jobs": [], "scripts": {}, "config": ` + settings + `}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := setting.AuthorizedRunners{AppliesTo: setting.RunnerScope{AllJobs: true}}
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
				commands: []string{"docker run --rm ghcr.io/x/y:1 z", "./a.sh && ./b.sh", "./a.sh", "./b.sh"}, scripts: []string{"a.sh", "b.sh"}, line: 2,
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
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got want
			for _, r := range runnerRequests(ciOf(t, tt.ci).Jobs[0]) {
				var tags []string
				for _, tag := range r.Labels {
					tags = append(tags, tag.Text)
				}
				got.requests = append(got.requests, request{tags, r.Matrix})
			}
			assert.Equal(t, tt.want, got)
		})
	}
}
