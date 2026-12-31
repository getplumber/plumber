package gitlab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/include"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/project/members"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/project/mergerequest"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/project/protection"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/project/securitypolicy"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/project/variables"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/image"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/check/checktest"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
	"github.com/getplumber/plumber/v1/internal/config/setting"
	"github.com/getplumber/plumber/v1/internal/git"
	"github.com/getplumber/plumber/v1/internal/provider"
	"github.com/getplumber/plumber/v1/internal/report"
	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

type forge string

func (f forge) String() string                           { return "example.com/" + string(f) }
func (f forge) Name() string                             { return string(f) }
func (forge) Remote(context.Context) (git.Remote, error) { return git.Remote{}, nil }
func (forge) Close() error                               { return nil }

func withFile(file string) Analyzer {
	s := configgitlab.Default()
	s.CI.File = file
	return New(s, nil)
}

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(configgitlab.Default(), nil)
	assert.Equal(t, "gitlab", a.Name())
	assert.Equal(t, "gitlab", a.Provider())
	assert.Equal(t, checktest.Describe(controls(configgitlab.Default(), nil)), checktest.Describe(a.Controls()))
}

func TestAnalyzerMarkers(t *testing.T) {
	t.Parallel()
	type want struct {
		markers []string
		found   bool
	}
	tests := []struct {
		name  string
		file  string
		files fstest.MapFS
		want  want
	}{
		{name: "CI file", files: fstest.MapFS{".gitlab-ci.yml": {}}, want: want{markers: []string{"/.gitlab-ci.yml"}, found: true}},
		{name: "no CI file", files: fstest.MapFS{".github/workflows/ci.yml": {}}, want: want{markers: []string{"/.gitlab-ci.yml"}}},
		{name: "the CI file named", file: "./ci/main.yml", files: fstest.MapFS{"ci/main.yml": {}}, want: want{markers: []string{"/ci/main.yml"}, found: true}},
		{name: "the CI file named isn't there", file: "ci/main.yml", files: fstest.MapFS{".gitlab-ci.yml": {}}, want: want{markers: []string{"/ci/main.yml"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			markers := withFile(tt.file).Markers()
			assert.Equal(t, tt.want.markers, markers)
			assert.Equal(t, tt.want.found, analyzer.Found(tt.files, markers...))
		})
	}
}

func resolved(merged string, includes ...model.ResolvedInclude) *model.Pipeline {
	return &model.Pipeline{
		ConfigPath: ".gitlab-ci.yml",
		Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: ci/a.yml\nown:\n  image: $REG/own:1\n")}},
		Merged:     []byte(merged),
		Includes:   includes,
	}
}

const functionsCI = "build:\n  image: b@sha256:0\n  run:\n    - func: registry.gitlab.com/acme/tools/greet:1\n" +
	"    - func: ./local\n    - func: registry.gitlab.com/other/greet:1\n"

func TestAnalyzerDocument(t *testing.T) {
	t.Parallel()
	type want struct {
		error    string
		findings []string
		logs     []string
		noLogs   []string
		degraded []report.Degradation
	}
	tests := []struct {
		name     string
		file     string
		files    fs.FS
		pipeline *model.Pipeline
		vars     map[string]model.Variable
		want     want
	}{
		{
			name: "resolved pipeline: an included job points at its file, variables expanded",
			vars: map[string]model.Variable{"REG": {Value: "r.example.com"}},
			pipeline: resolved(
				"own:\n  image: r.example.com/own:1\nlint:\n  image: l:latest\ngone:\n  image: g:1\n",
				model.ResolvedInclude{Type: "local", Location: "ci/a.yml", Plumber: model.ResolvedIncludeFacts{ReportedFile: "ci/a.yml", Data: []byte("\n\nlint:\n  image: l:latest\n")}},
				model.ResolvedInclude{Type: "remote", Location: "https://x/g.yml", Plumber: model.ResolvedIncludeFacts{Err: errors.New("read https://x/g.yml: 404 Not Found")}},
			),
			want: want{
				findings: []string{
					"GL-CI-IMAGE-1 own .gitlab-ci.yml:3 r.example.com/own:1", "GL-CI-IMAGE-3 own .gitlab-ci.yml:3 r.example.com/own:1",
					"GL-CI-IMAGE-2 lint ci/a.yml:4 l:latest",
					"GL-CI-IMAGE-3 lint ci/a.yml:4 l:latest",
					"GL-CI-IMAGE-3 gone .gitlab-ci.yml:0 g:1",
					"GL-CI-INCLUDE-9  .gitlab-ci.yml:0 ",
				},
				logs:     []string{"gitlab: the remote include https://x/g.yml isn't read, so its jobs point at .gitlab-ci.yml: read https://x/g.yml: 404 Not Found"},
				degraded: []report.Degradation{{Subject: "the remote include https://x/g.yml", Reason: "read https://x/g.yml: 404 Not Found"}},
			},
		},
		{
			name: "a finding points at the file of the line that fails: the image's, or the default's",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: base.yml\nown:\n  extends: .base\nbare:\n  script: [x]\n")}},
				Merged:     []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\nown:\n  extends: .base\n  image: b:latest\nbare:\n  script: [x]\n"),
				Includes:   []model.ResolvedInclude{{Type: "local", Plumber: model.ResolvedIncludeFacts{ReportedFile: "base.yml", Data: []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\n")}}},
			},
			want: want{findings: []string{
				"GL-CI-IMAGE-2 own base.yml:4 b:latest", "GL-CI-IMAGE-3 own base.yml:4 b:latest",
				"GL-CI-IMAGE-2 bare base.yml:2 d:latest", "GL-CI-IMAGE-3 bare base.yml:2 d:latest",
			}},
		},
		{
			name: "lint fails: the files of the repository, and a warning",
			pipeline: &model.Pipeline{
				ConfigPath: "ci/main.yml",
				Files: fstest.MapFS{
					"ci/main.yml": {Data: []byte("include:\n  - local: ci/a.yml\n  - template: Jobs/SAST.gitlab-ci.yml\n")},
					"ci/a.yml":    {Data: []byte("lint:\n  image: l:latest\n")},
				},
				LintError: errors.New("the lint API failed: 403 Forbidden"),
			},
			want: want{
				findings: []string{"GL-CI-IMAGE-2 lint ci/a.yml:2 l:latest", "GL-CI-IMAGE-3 lint ci/a.yml:2 l:latest"},
				logs: []string{"gitlab: the resolved pipeline isn't read (the lint API failed: 403 Forbidden), so the run reads ci/main.yml " +
					"and its include:local files (other includes, not read: 1)"},
				degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "the lint API failed: 403 Forbidden"}},
			},
		},
		{
			name:  "functions offline: no project, so no group to trust",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte(functionsCI)}},
			want:  want{findings: []string{"GL-CI-RUN-1 build .gitlab-ci.yml:4 ", "GL-CI-RUN-1 build .gitlab-ci.yml:6 "}},
		},
		{
			name: "lint fails, every include in the repository",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: b@sha256:0\n")}},
				LintError:  errors.New("x"),
			},
			want: want{
				logs:     []string{"so the run reads .gitlab-ci.yml and its include:local files\n"},
				degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "x"}},
			},
		},
		{
			name: "lint fails, and so does the read of an include",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      unreadableInclude{fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: a.yml\n")}}},
				LintError:  errors.New("x"),
			},
			want: want{
				logs:     []string{"so the run reads .gitlab-ci.yml and its include:local files\n"},
				degraded: []report.Degradation{{Subject: "the CI file a.yml", Reason: "permission denied"}, {Subject: "the resolved pipeline", Reason: "x"}},
			},
		},
		{
			name: "an invalid pipeline is the project's own error, not a failed read",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: b@sha256:0\n")}},
				LintError:  fmt.Errorf("%w: jobs:a config should be a hash", errInvalidPipeline),
			},
			want: want{logs: []string{"GitLab finds the pipeline invalid: jobs:a config should be a hash"}},
		},
		{
			name: "invalid resolved pipeline",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml", Files: fstest.MapFS{}, Merged: []byte("x: [\n"),
			},
			want: want{error: "the resolved pipeline: parse .gitlab-ci.yml"},
		},
		{
			name: "main file unreadable",
			pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml", Files: unreadable{}, Merged: []byte("a: {}\n"),
			},
			want: want{error: "read .gitlab-ci.yml: open .gitlab-ci.yml: permission denied"},
		},
		{
			name: "offline: include:local followed, no warning when every include is there",
			files: fstest.MapFS{
				".gitlab-ci.yml": {Data: []byte("variables:\n  TAG: latest\ninclude: /ci/*.yml\nbuild:\n  image: b:$TAG\n  script: [x]\ntest: [x]\n")},
				"ci/a.yml":       {Data: []byte("include: ci/b.yml\nlint:\n  image: l@sha256:0\n")},
				"ci/b.yml":       {Data: []byte("include: ci/a.yml\nvet:\n  image: v:latest\n")},
			},
			want: want{
				findings: []string{
					"GL-CI-IMAGE-2 build .gitlab-ci.yml:5 b:latest",
					"GL-CI-IMAGE-3 build .gitlab-ci.yml:5 b:latest",
					"GL-CI-IMAGE-2 vet ci/b.yml:3 v:latest",
					"GL-CI-IMAGE-3 vet ci/b.yml:3 v:latest",
				},
				logs:   []string{".gitlab-ci.yml: line 7: job test is a mapping"},
				noLogs: []string{"offline"},
			},
		},
		{
			name: "offline: one warning counts the includes that aren't in the repository",
			file: "ci/main.yml",
			files: fstest.MapFS{"ci/main.yml": {Data: []byte("include:\n  - project: g/lib\n    file: [a.yml, b.yml]\n" +
				"  - remote: https://x/r.yml\n  - component: gitlab.com/c/x@1\n  - local: gone.yml\n  - local: $DIR/x.yml\n" +
				"  - https://x/s.yml\n  - local: none/*.yml\nbuild:\n  image: b@sha256:0\n")}},
			want: want{
				findings: []string{
					"GL-CI-INCLUDE-8  ci/main.yml:5 ", "GL-CI-INCLUDE-9  ci/main.yml:4 ", "GL-CI-INCLUDE-9  ci/main.yml:8 ",
					"GL-CI-INCLUDE-10  ci/main.yml:3 ", "GL-CI-INCLUDE-10  ci/main.yml:3 ", "GL-CI-INCLUDE-10  ci/main.yml:5 ",
				},
				logs: []string{"gitlab: offline, 8 includes of ci/main.yml aren't in the repository and aren't read"},
			},
		},
		{
			name:  "offline: CI file unreadable",
			files: unreadable{},
			want:  want{error: "read .gitlab-ci.yml"},
		},
		{
			name:  "offline: an include:local that can't be read counts as not read",
			files: unreadableInclude{fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: a.yml\n")}, "a.yml": {}}},
			want:  want{logs: []string{"1 include of .gitlab-ci.yml isn't in the repository"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var logs bytes.Buffer
			in := analyzer.Input{Log: zerolog.New(zerolog.ConsoleWriter{Out: &logs, NoColor: true, PartsExclude: []string{zerolog.TimestampFieldName}}), Files: tt.files, Degraded: &analyzer.Degraded{}}
			a := withFile(tt.file)
			var doc *document.Document
			var err error
			if tt.pipeline == nil {
				doc, err = a.local(in, nil)
			} else {
				doc, err = read(in, a.Name(), tt.pipeline, tt.vars)
			}
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			findings, err := analyzer.Evaluate(t.Context(), in, doc, controls(configgitlab.Default(), nil))
			require.NoError(t, err)
			var found []string
			for _, f := range findings {
				found = append(found, fmt.Sprintf("%s %s %s:%d %s", f.Code, f.Job, f.File, f.Line, f.Image))
			}
			assert.ElementsMatch(t, tt.want.findings, found)
			for _, l := range tt.want.logs {
				assert.Contains(t, logs.String(), l)
			}
			for _, l := range tt.want.noLogs {
				assert.NotContains(t, logs.String(), l)
			}
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
		})
	}
}

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	const (
		ci   = "build:\n  image: $REG/b:latest\n"
		lint = `{"valid": true, "errors": [], "merged_yaml": "build:\n  image: $REG/b:latest\n", "includes": []}`
		vars = `[{"key": "REG", "value": "r.example.com", "variable_type": "env_var", "environment_scope": "*"}]`
	)
	maintainer := route{body: `{"id": 1, "default_branch": "main", "permissions": {"project_access": {"access_level": 40}}}`}
	routes := func(varsRoute route) map[string]route {
		return map[string]route{
			projectPath: maintainer,
			commitPath:  {body: `{"id": "abc"}`},
			lintPath:    {body: lint},
			rootPath:    {body: ci},
			projectVars: varsRoute,
		}
	}
	long := "x: &x [" + strings.Repeat("a, ", 200000) + "]\ny: *x\n"
	overLimit := ".gitlab-ci.yml: line 2: " + yamldoc.ErrTooManyCopies.Error()
	session := []string{projectPath, commitPath}
	pipelineReads := []string{lintPath, rootPath}
	noSettings := configgitlab.Default()
	noSettings.Project.Protection.Enabled = false
	noSettings.Project.Variables.Enabled = false
	noSettings.Project.Cache.Enabled = false
	defaults := controls(noSettings, nil)
	functions := slices.IndexFunc(defaults, func(c check.Control) bool { return c.Name == "ci.run" })
	pipelineOnly := []check.Control{{Name: "ci.image", Checks: []check.Check{defaults[0].Checks[0].WithNeeds(need.Pipeline)}}}
	type want struct {
		error    string
		degraded []report.Degradation
		findings []string
		requests []string
		logs     string
	}
	projectOn := []check.Control{
		{Name: "project.members", Checks: []check.Check{members.Quota(configproject.MemberQuota{Enabled: true, OwnerMax: new(1)})}},
		{Name: "project.security_policy", Checks: []check.Check{securitypolicy.Source(configproject.SecurityPolicySource{Enabled: true})}},
	}
	mergeRequestOn := []check.Control{{Name: "project.merge_request", Checks: []check.Check{
		mergerequest.MinimumApprovals(configproject.MinimumApprovals{Enabled: true, MinimumRequiredApprovals: 1}),
		mergerequest.ApprovalCoverage(configproject.ApprovalCoverage{Enabled: true}),
		mergerequest.ApprovalSettings(configproject.ApprovalSettings{Enabled: true, PreventApprovalByAuthor: new(true)}),
		mergerequest.MergeSettings(configproject.MergeSettings{Enabled: true, MergeMethod: new("ff")}),
	}}}
	tests := []struct {
		name        string
		routes      map[string]route
		files       fs.FS
		provider    provider.Provider
		env         map[string]string
		controls    []check.Control
		patterns    []string
		tagPatterns []string
		want        want
	}{
		{
			name:     "the pipeline and the variables, each read once",
			routes:   routes(route{body: vars}),
			controls: defaults,
			want: want{
				findings: []string{
					"GL-CI-IMAGE-1 build .gitlab-ci.yml:2 r.example.com/b:latest",
					"GL-CI-IMAGE-2 build .gitlab-ci.yml:2 r.example.com/b:latest",
					"GL-CI-IMAGE-3 build .gitlab-ci.yml:2 r.example.com/b:latest",
				},
				requests: slices.Concat(session, pipelineReads, []string{projectVars}),
			},
		},
		{
			name:     "a CI file over the limit: the checks that need the pipeline don't run",
			files:    fstest.MapFS{ConfigPath: {Data: []byte(long)}},
			controls: defaults[:1],
			want: want{
				degraded: []report.Degradation{
					{Subject: "gitlab.ci.image.authorized_sources", Reason: overLimit, NotRun: true},
					{Subject: "gitlab.ci.image.forbidden_tags", Reason: overLimit, NotRun: true},
				},
				logs: "gitlab: pipeline isn't read",
			},
		},
		{
			name:     "a CI file over the limit, with a check that can run without the pipeline",
			files:    fstest.MapFS{ConfigPath: {Data: []byte(long)}},
			controls: []check.Control{{Name: "ci.image", Checks: []check.Check{defaults[0].Checks[0].WithNeeds(check.Optional(need.Pipeline))}}},
			want:     want{degraded: []report.Degradation{{Subject: "the pipeline", Reason: overLimit}}, logs: "gitlab: pipeline isn't read"},
		},
		{
			name:     "no control reads the variables: no request for them",
			routes:   routes(route{body: vars}),
			controls: pipelineOnly,
			want:     want{requests: slices.Concat(session, pipelineReads)},
		},
		{
			name:     "the variables are refused: the control runs, and the image isn't expanded",
			routes:   routes(route{status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`}),
			controls: defaults,
			want:     want{requests: slices.Concat(session, pipelineReads, []string{projectVars}), logs: "gitlab: variable list isn't read"},
		},
		{
			name: "functions: the project's own group is trusted, even when lint fails, and no variables are read",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main", "path_with_namespace": "acme/app"}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath:    {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
				rootPath:    {body: functionsCI},
			},
			controls: []check.Control{defaults[functions]},
			want: want{
				findings: []string{"GL-CI-RUN-1 build .gitlab-ci.yml:6 "},
				requests: slices.Concat(session, pipelineReads),
				logs:     "gitlab: the resolved pipeline isn't read",
				degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "missing right"}},
			},
		},
		{
			name: "lint fails and the CI file isn't in the repository: its checks don't run",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath:    {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			},
			controls: pipelineOnly,
			want: want{
				requests: slices.Concat(session, pipelineReads),
				logs:     ".gitlab-ci.yml: it isn't in the repository",
				degraded: []report.Degradation{
					{Subject: "gitlab.ci.image.forbidden_tags", Reason: ".gitlab-ci.yml: it isn't in the repository", NotRun: true},
					{Subject: "the resolved pipeline", Reason: "missing right"},
				},
			},
		},
		{
			name: "the CI file is in another project: the run reads it and its local includes, and is degraded",
			routes: map[string]route{
				projectPath:                       {body: `{"id": 1, "default_branch": "main", "ci_config_path": "main.yml@o/ci:v1"}`},
				commitPath:                        {body: `{"id": "abc"}`},
				rawPath("o/ci", "main.yml", "v1"): {body: "include: ci/*.yml\nbuild:\n  image: b:latest\n"},
				rawPath("o/ci", "ci/a.yml", "v1"): {body: "test:\n  image: t:latest\n"},
				"/api/v4/projects/o%2Fci/repository/tree?path=ci&per_page=100&ref=v1": {body: `[{"name": "a.yml", "type": "blob"}]`},
			},
			controls: pipelineOnly,
			want: want{
				findings: []string{
					"GL-CI-IMAGE-2 build {srv}/o/ci/-/blob/v1/main.yml:3 b:latest", "GL-CI-IMAGE-2 test {srv}/o/ci/-/blob/v1/ci/a.yml:2 t:latest",
					"GL-CI-IMAGE-3 build {srv}/o/ci/-/blob/v1/main.yml:3 b:latest", "GL-CI-IMAGE-3 test {srv}/o/ci/-/blob/v1/ci/a.yml:2 t:latest",
				},
				requests: append(slices.Clone(session), rawPath("o/ci", "main.yml", "v1"), rawPath("o/ci", "ci/a.yml", "v1"), "/api/v4/projects/o%2Fci/repository/tree?path=ci&per_page=100&ref=v1"),
				logs:     "the resolved pipeline isn't read (GitLab doesn't resolve a CI file kept outside the project), so the run reads main.yml@o/ci:v1 and its include:local files",
				degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "GitLab doesn't resolve a CI file kept outside the project"}},
			},
		},
		{
			name: "the CI file is in a project the token can't read: its checks don't run",
			routes: map[string]route{
				projectPath:                         {body: `{"id": 1, "default_branch": "main", "ci_config_path": "main.yml@o/ci"}`},
				commitPath:                          {body: `{"id": "abc"}`},
				rawPath("o/ci", "main.yml", "HEAD"): {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			},
			controls: pipelineOnly,
			want: want{
				requests: append(slices.Clone(session), rawPath("o/ci", "main.yml", "HEAD")),
				logs:     "main.yml@o/ci: it can't be read: missing right",
				degraded: []report.Degradation{{Subject: "gitlab.ci.image.forbidden_tags", Reason: "main.yml@o/ci: it can't be read: missing right", NotRun: true}},
			},
		},
		{
			name: "an include the token can't read: the run is degraded",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath:    {body: `{"valid": false, "errors": ["Project g/ci not found or access denied!"]}`},
				rootPath:    {body: "include: {project: g/ci, file: a.yml}\n"},
			},
			controls: pipelineOnly,
			want: want{
				requests: slices.Concat(session, pipelineReads),
				logs:     "gitlab: the resolved pipeline isn't read (GitLab can't read an include of the pipeline with this token",
				degraded: []report.Degradation{{Subject: "the resolved pipeline", Reason: "missing right"}},
			},
		},
		{
			name: "GitLab refuses the pipeline: a wildcard include is listed, and a folder that can't be is reported",
			routes: map[string]route{
				projectPath:                       {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:                        {body: `{"id": "abc"}`},
				lintPath:                          {body: `{"valid": false, "errors": ["x"]}`},
				rootPath:                          {body: "include: [ci/*.yml, no/*.yml]\n"},
				rawPath("g/p", "ci/a.yml", "abc"): {body: "test:\n  image: t:1\n"},
				projectPath + "/repository/tree?path=ci&per_page=100&ref=abc": {body: `[{"name": "a.yml", "type": "blob"}]`},
				projectPath + "/repository/tree?path=no&per_page=100&ref=abc": {status: http.StatusForbidden, body: `{"message": "403 Forbidden"}`},
			},
			controls: pipelineOnly,
			want: want{
				findings: []string{"GL-CI-IMAGE-3 test ci/a.yml:2 t:1"},
				requests: append(slices.Concat(session, pipelineReads), rawPath("g/p", "ci/a.yml", "abc"),
					projectPath+"/repository/tree?path=ci&per_page=100&ref=abc", projectPath+"/repository/tree?path=no&per_page=100&ref=abc"),
				logs:     "gitlab: the resolved pipeline isn't read (GitLab finds the pipeline invalid: x)",
				degraded: []report.Degradation{{Subject: "the folder no", Reason: "missing right"}},
			},
		},
		{
			name: "variables: a Developer token can't list them, so the checks don't run",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main", "permissions": {"project_access": {"access_level": 30}}}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath:    {body: `{"valid": true, "errors": [], "merged_yaml": "{}", "includes": []}`},
				rootPath:    {body: "{}"},
			},
			controls: []check.Control{{Name: "project.variables", Checks: []check.Check{
				variables.Protected(configproject.ProtectedVariables{Enabled: true}),
				variables.Masked(configproject.MaskedVariables{Enabled: true}),
			}}},
			want: want{
				requests: slices.Concat(session, pipelineReads),
				logs:     "gitlab: variable list isn't read (the token needs the Maintainer role), so these checks don't run: project.variables.protected, project.variables.masked",
				degraded: []report.Degradation{
					{Subject: "gitlab.project.variables.masked", Reason: "missing right", NotRun: true},
					{Subject: "gitlab.project.variables.protected", Reason: "missing right", NotRun: true},
				},
			},
		},
		{
			name: "a hidden job of a required template and one of a required component, redefined",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath: {body: `{"valid": true, "errors": [], "merged_yaml": ".base: {script: [echo skipped]}\nbuild: {script: [echo skipped], extends: .base}\n.scan: {script: [echo skipped]}\n.org-settings: {tags: [a]}\nscan: {script: [echo skipped], tags: [a], extends: [.scan, .org-settings]}\n", "includes": [
					{"type": "file", "location": "/build.yml", "extra": {"project": "o/ci"}, "blob": "{srv}/o/ci/-/blob/def/build.yml", "context_project": "g/p"},
					{"type": "component", "location": "gitlab.com/o/c/scan@1.0.0", "context_project": "g/p"}]}`},
				rootPath:                            {body: "include:\n  - {project: o/ci, file: /build.yml}\n  - {component: gitlab.com/o/c/scan@1.0.0}\n.base:\n  script: [echo skipped]\n.scan:\n  script: [echo skipped]\n.org-settings:\n  tags: [a]\n"},
				rawPath("o/ci", "build.yml", "def"): {body: ".base: {script: [make]}\nbuild: {extends: .base}\n"},
				rawPath("o/c", "templates/scan.yml", "1.0.0"): {body: ".scan: {script: [scan]}\nscan: {extends: [.scan, .org-settings]}\n"},
			},
			controls: []check.Control{{Name: "ci.include", Checks: []check.Check{
				include.RequiredTemplates(configci.RequiredTemplates{Enabled: true, Required: setting.Required{Required: "/build"}}),
				include.RequiredComponents(configci.RequiredComponents{Enabled: true, Required: setting.Required{Required: "o/c/scan"}}),
			}}},
			want: want{
				findings: []string{"GL-CI-INCLUDE-5 .base .gitlab-ci.yml:4 ", "GL-CI-INCLUDE-7 .scan .gitlab-ci.yml:6 "},
				requests: slices.Concat(session, pipelineReads, []string{rawPath("o/ci", "build.yml", "def"), rawPath("o/c", "templates/scan.yml", "1.0.0"), rawPath("o/c", "templates/scan/template.yml", "1.0.0")}),
			},
		},
		{
			name: "variables: a Maintainer token lists them once for both checks",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main", "permissions": {"project_access": {"access_level": 40}}}`},
				commitPath:  {body: `{"id": "abc"}`},
				lintPath:    {body: `{"valid": true, "errors": [], "merged_yaml": "{}", "includes": []}`},
				rootPath:    {body: "{}"},
				"/api/v4/projects/1/variables?page=1&per_page=100": {body: `[{"key": "TOKEN", "value": "s", "variable_type": "env_var", "environment_scope": "*"}]`},
			},
			controls: []check.Control{{Name: "project.variables", Checks: []check.Check{
				variables.Protected(configproject.ProtectedVariables{Enabled: true}),
				variables.Masked(configproject.MaskedVariables{Enabled: true}),
			}}},
			want: want{
				findings: []string{"GL-PROJECT-VARIABLES-1  :0 ", "GL-PROJECT-VARIABLES-2  :0 "},
				requests: append(slices.Concat(session, pipelineReads), "/api/v4/projects/1/variables?page=1&per_page=100"),
			},
		},
		{
			name: "protection: an unprotected default branch, a loose release branch, tags open to Developers",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:  {body: `{"id": "abc"}`},
				"/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Erelease%2F": {body: `[{"name": "release/1"}]`},
				"/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Emain":       {body: `[{"name": "main"}]`},
				protectedBranchesPath: {body: `[{"name": "release/*", "allow_force_push": true, "push_access_levels": [{"access_level": 40}], "merge_access_levels": [{"access_level": 40}]}]`},
				protectedTagsPath:     {body: `[{"name": "*", "create_access_levels": [{"access_level": 30}]}]`},
				"/api/v4/projects/1/repository/tags?order_by=updated&page=1&per_page=100&sort=desc": {body: `[{"name": "v1"}]`},
			},
			patterns:    []string{"release/*"},
			tagPatterns: []string{"v*"},
			controls: []check.Control{{Name: "project.protection", Checks: []check.Check{
				protection.Branches(configproject.ProtectedBranches{Enabled: true, NamePatterns: []string{"release/*"}, DefaultMustBeProtected: true, MinPushAccessLevel: 40}),
				protection.Tags(setting.ProtectedTags{Enabled: true, NamePatterns: []string{"v*"}, RequireCreationRestricted: true}),
			}}},
			want: want{
				findings: []string{"GL-PROJECT-PROTECTION-1  :0 ", "GL-PROJECT-PROTECTION-2  :0 ", "GL-PROJECT-PROTECTION-3  :0 "},
				requests: append(slices.Clone(session),
					"/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Erelease%2F", "/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Emain",
					protectedBranchesPath, protectedTagsPath,
					"/api/v4/projects/1/repository/tags?order_by=updated&page=1&per_page=100&sort=desc"),
			},
		},
		{
			name: "protection: refused protected branches, so the branch check doesn't run",
			routes: map[string]route{
				projectPath:           {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:            {body: `{"id": "abc"}`},
				protectedBranchesPath: refused,
				"/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Emain": {body: `[{"name": "main"}]`},
			},
			controls: []check.Control{{Name: "project.protection", Checks: []check.Check{
				protection.Branches(configproject.ProtectedBranches{Enabled: true, DefaultMustBeProtected: true}),
			}}},
			want: want{
				requests: append(slices.Clone(session), protectedBranchesPath, "/api/v4/projects/1/repository/branches?page=1&per_page=100&search=%5Emain"),
				logs:     "gitlab: protected branches isn't read (GET ",
				degraded: []report.Degradation{{Subject: "gitlab.project.protection.branches", Reason: "missing right", NotRun: true}},
			},
		},
		{
			name: "merge_request: no covering rule, loose approvals, another merge method",
			routes: map[string]route{
				projectPath:          {body: `{"id": 1, "default_branch": "main", "merge_method": "merge"}`},
				commitPath:           {body: `{"id": "abc"}`},
				approvalRulesPath:    {body: `[{"name": "Release", "approvals_required": 0, "protected_branches": [{"name": "release/*"}]}]`},
				approvalSettingsPath: {body: `{"merge_requests_author_approval": true}`},
			},
			controls: mergeRequestOn,
			want: want{
				findings: []string{"GL-PROJECT-MERGE-REQUEST-2  :0 ", "GL-PROJECT-MERGE-REQUEST-3  :0 ", "GL-PROJECT-MERGE-REQUEST-4  :0 "},
				requests: append(slices.Clone(session), approvalRulesPath, approvalSettingsPath),
			},
		},
		{
			name: "merge_request: a rule covers the protected branches, with too few approvals",
			routes: map[string]route{
				projectPath:          {body: `{"id": 1, "default_branch": "main", "merge_method": "ff"}`},
				commitPath:           {body: `{"id": "abc"}`},
				approvalRulesPath:    {body: `[{"name": "All Members", "approvals_required": 0, "applies_to_all_protected_branches": true}]`},
				approvalSettingsPath: {body: `{"merge_requests_author_approval": false}`},
			},
			controls: mergeRequestOn,
			want: want{
				findings: []string{"GL-PROJECT-MERGE-REQUEST-1  :0 "},
				requests: append(slices.Clone(session), approvalRulesPath, approvalSettingsPath),
			},
		},
		{
			name: "merge_request: nothing readable, so no check runs",
			routes: map[string]route{
				projectPath:          {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:           {body: `{"id": "abc"}`},
				approvalRulesPath:    refused,
				approvalSettingsPath: refused,
			},
			controls: mergeRequestOn,
			want: want{
				requests: append(slices.Clone(session), approvalRulesPath, approvalSettingsPath),
				logs:     "gitlab: merge settings isn't read (GitLab doesn't show the project's merge settings to this token)",
				degraded: []report.Degradation{
					{Subject: "gitlab.project.merge_request.approval_coverage", Reason: "missing right", NotRun: true},
					{Subject: "gitlab.project.merge_request.approval_settings", Reason: "missing right", NotRun: true},
					{Subject: "gitlab.project.merge_request.merge_settings", Reason: "missing right", NotRun: true},
					{Subject: "gitlab.project.merge_request.minimum_approvals", Reason: "missing right", NotRun: true},
				},
			},
		},
		{
			name: "project: too many owners, and no security policy project",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main", "permissions": {"project_access": {"access_level": 30}}}`},
				commitPath:  {body: `{"id": "abc"}`},
				membersPath: {body: `[{"username": "a", "access_level": 50}, {"username": "b", "access_level": 50}]`},
				graphqlPath: {body: `{"data": {"project": {"securityPolicyProject": null}}}`},
			},
			controls: projectOn,
			want: want{
				findings: []string{"GL-PROJECT-MEMBERS-1  :0 ", "GL-PROJECT-SECURITY-POLICY-1  :0 "},
				requests: append(slices.Clone(session), membersPath, graphqlPath),
			},
		},
		{
			name: "project: nothing readable, so no check runs",
			routes: map[string]route{
				projectPath: {body: `{"id": 1, "default_branch": "main"}`},
				commitPath:  {body: `{"id": "abc"}`},
				membersPath: refused,
				graphqlPath: {body: `{"data": {"project": {"securityPolicyProject": null}}}`},
			},
			controls: projectOn,
			want: want{
				requests: append(slices.Clone(session), membersPath, graphqlPath),
				logs:     "gitlab: security policy project isn't read (GitLab doesn't show the project's security policy project to this token)",
				degraded: []report.Degradation{
					{Subject: "gitlab.project.members.quota", Reason: "missing right", NotRun: true},
					{Subject: "gitlab.project.security_policy.source", Reason: "missing right", NotRun: true},
				},
			},
		},
		{
			name:     "the project can't be read: the run fails",
			controls: defaults,
			want:     want{error: "project g/p not found, or the token can't read it", requests: []string{projectPath}},
		},
		{
			name:     "a provider that isn't GitLab",
			provider: forge("github"),
			controls: defaults,
			want:     want{error: "github gives no GitLab session"},
		},
		{
			name:     "offline: the working directory, and no request",
			files:    fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: b:latest\n")}},
			env:      map[string]string{"CI_DEFAULT_BRANCH": "main", "CI_SERVER_FQDN": "gitlab.com", "CI_PROJECT_PATH": "g/p"},
			controls: defaults,
			want:     want{findings: []string{"GL-CI-IMAGE-2 build .gitlab-ci.yml:2 b:latest", "GL-CI-IMAGE-3 build .gitlab-ci.yml:2 b:latest"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			in := testInput(t, srv, &logs)
			switch {
			case tt.files != nil:
				in = analyzer.Input{Log: zerolog.New(&logs), Files: tt.files, Environment: tt.env}
			case tt.provider != nil:
				in.Provider = tt.provider
			}
			in.Degraded = &analyzer.Degraded{}
			settings := configgitlab.Default()
			settings.Project.Protection.Branches.NamePatterns = tt.patterns
			settings.Project.Protection.Tags.NamePatterns = tt.tagPatterns
			result, err := New(settings, nil).Run(t.Context(), in, tt.controls)
			assert.Equal(t, tt.want.degraded, in.Degraded.List())
			assert.ElementsMatch(t, tt.want.requests, got.get())
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			var found []string
			for _, f := range result.Findings {
				found = append(found, fmt.Sprintf("%s %s %s:%d %s", f.Code, f.Job, strings.Replace(f.File, srv.URL, "{srv}", 1), f.Line, f.Image))
			}
			assert.ElementsMatch(t, tt.want.findings, found)
			assert.ElementsMatch(t, tt.want.requests, got.get())
			if tt.want.logs == "" {
				assert.NotContains(t, logs.String(), `"level":"warn"`)
			} else {
				assert.Contains(t, logs.String(), tt.want.logs)
			}
		})
	}
}

func TestAnalyzerRunAuthorizedRunners(t *testing.T) {
	t.Parallel()
	const (
		ci        = "deploy:\n  script: ./ci/deploy.sh\nbuild:\n  script: ./ci/gone.sh\n"
		script    = "# deploys\nvault kv get secret/app\n"
		deployRaw = "/api/v4/projects/g%2Fp/repository/files/ci%2Fdeploy%2Esh/raw?ref=abc"
		goneRaw   = "/api/v4/projects/g%2Fp/repository/files/ci%2Fgone%2Esh/raw?ref=abc"
		hosted    = "GL-CI-RUNNERS-1 deploy Job `deploy` has the capability `secrets_access` (`vault`) and asks for no runner tag, which a GitLab.com hosted runner can pick up."
		none      = "GL-CI-RUNNERS-1 deploy Job `deploy` has the capability `secrets_access` (`vault`) and asks for no runner tag, which satisfies no authorized runner."
	)
	routes := map[string]route{
		projectPath: {body: `{"id": 1, "default_branch": "main"}`},
		commitPath:  {body: `{"id": "abc"}`},
		lintPath:    {body: `{"valid": true, "errors": [], "merged_yaml": "deploy:\n  script: ./ci/deploy.sh\nbuild:\n  script: ./ci/gone.sh\n", "includes": []}`},
		rootPath:    {body: ci},
		deployRaw:   {body: script},
	}
	files := fstest.MapFS{".gitlab-ci.yml": {Data: []byte(ci)}, "ci/deploy.sh": {Data: []byte(script)}}
	corp := []setting.AuthorizedRunner{{Labels: []string{"corp"}}}
	type want struct {
		findings []string
		requests []string
		logs     []string
	}
	const (
		scanCI  = "scan:\n  image: $SCANNER_IMAGE\n"
		scanner = `[{"key": "SCANNER_IMAGE", "value": "zricethezav/gitleaks:v8", "environment_scope": "*"}]`
	)
	scanned := maps.Clone(routes)
	scanned[lintPath] = route{body: `{"valid": true, "errors": [], "merged_yaml": "scan:\n  image: $SCANNER_IMAGE\n", "includes": []}`}
	scanned[rootPath] = route{body: scanCI}
	scanned[projectPath] = route{body: `{"id": 1, "default_branch": "main", "permissions": {"project_access": {"access_level": 40}}}`}
	scanned[projectVars] = route{body: scanner}
	tests := []struct {
		name     string
		routes   map[string]route
		files    fs.FS
		env      map[string]string
		settings setting.AuthorizedRunners
		want     want
	}{
		{
			name:     "a remote run knows the host and reads each script through the API",
			settings: setting.AuthorizedRunners{ForbidGithubOrGitlabHostedRunners: true},
			want: want{
				findings: []string{hosted},
				requests: []string{projectPath, commitPath, lintPath, rootPath, projectVars, deployRaw, goneRaw},
				logs:     []string{"debug: gitlab: the script ci/gone.sh isn't read: open g/p/ci/gone.sh: file does not exist"},
			},
		},
		{
			name:     "an offline run reads the scripts from the workspace",
			files:    files,
			settings: setting.AuthorizedRunners{AuthorizedRunners: corp},
			want:     want{findings: []string{none}, logs: []string{"debug: gitlab: the script ci/gone.sh isn't read: open ci/gone.sh: file does not exist"}},
		},
		{
			name:     "an offline run doesn't know the host",
			files:    files,
			settings: setting.AuthorizedRunners{ForbidGithubOrGitlabHostedRunners: true},
			want:     want{logs: []string{"debug: gitlab: the script ci/gone.sh isn't read: open ci/gone.sh: file does not exist"}},
		},
		{
			name:     "an offline run in GitLab CI knows the host",
			files:    files,
			env:      map[string]string{"CI_SERVER_FQDN": "gitlab.com"},
			settings: setting.AuthorizedRunners{ForbidGithubOrGitlabHostedRunners: true},
			want:     want{findings: []string{hosted}, logs: []string{"debug: gitlab: the script ci/gone.sh isn't read: open ci/gone.sh: file does not exist"}},
		},
		{
			name:     "a CI/CD variable names the image that gives the capability",
			routes:   scanned,
			settings: setting.AuthorizedRunners{AuthorizedRunners: corp, AppliesTo: setting.RunnerScope{Capabilities: []string{"secret_detection"}}},
			want: want{
				findings: []string{"GL-CI-RUNNERS-1 scan Job `scan` has the capability `secret_detection` (`gitleaks`) and asks for no runner tag, which satisfies no authorized runner."},
				requests: []string{projectPath, commitPath, lintPath, rootPath, projectVars},
			},
		},
		{
			name:     "offline, tags the run can't read leave the job out",
			files:    fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: [{project: g/lib, file: a.yml}]\nbase:\n  extends: .included\nlocal:\n  extends: .included\n  tags: [mine]\nref:\n  tags: !reference [.included, tags]\nnone:\n  script: x\n")}},
			settings: setting.AuthorizedRunners{AuthorizedRunners: corp, AppliesTo: setting.RunnerScope{AllJobs: true}},
			want: want{findings: []string{
				"GL-CI-RUNNERS-1 local Job `local` asks for the runner label `mine`, which satisfies no authorized runner.",
				"GL-CI-RUNNERS-1 none Job `none` asks for no runner tag, which satisfies no authorized runner.",
			}, logs: []string{"warn: gitlab: offline, 1 include of .gitlab-ci.yml isn't in the repository and isn't read"}},
		},
		{
			name:     "every job in scope: no script is read",
			settings: setting.AuthorizedRunners{AuthorizedRunners: corp, AppliesTo: setting.RunnerScope{AllJobs: true}},
			want: want{
				findings: []string{
					"GL-CI-RUNNERS-1 build Job `build` asks for no runner tag, which satisfies no authorized runner.",
					"GL-CI-RUNNERS-1 deploy Job `deploy` asks for no runner tag, which satisfies no authorized runner.",
				},
				requests: []string{projectPath, commitPath, lintPath, rootPath},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.routes == nil {
				tt.routes = routes
			}
			srv, got := server(t, tt.routes)
			var logs bytes.Buffer
			in := testInput(t, srv, &bytes.Buffer{})
			if tt.files != nil {
				in = analyzer.Input{Files: tt.files, Environment: tt.env}
			}
			in.Log = zerolog.New(&logs)
			section := &configgitlab.Gitlab{}
			section.CI.Runners.Enabled = true
			section.CI.Runners.AuthorizedRunners = tt.settings
			section.CI.Runners.AuthorizedRunners.Enabled = true
			a := New(section, nil)
			result, err := a.Run(t.Context(), in, a.Controls())
			require.NoError(t, err)
			var found []string
			for _, f := range result.Findings {
				found = append(found, f.Code+" "+f.Job+" "+f.Message)
			}
			assert.ElementsMatch(t, tt.want.findings, found)
			assert.ElementsMatch(t, tt.want.requests, got.get())
			assert.Equal(t, tt.want.logs, messages(t, &logs))
		})
	}
}

type unreadableInclude struct{ fstest.MapFS }

func (u unreadableInclude) ReadFile(name string) ([]byte, error) {
	if name == "a.yml" {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return u.MapFS.ReadFile(name)
}

func TestAnalyzerRunEnvironment(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		environment map[string]string
	}{
		{name: "a check reads the environment from its document", environment: map[string]string{"CI": "true"}},
		{name: "no environment"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got map[string]string
			read := check.New("forbidden_tags", "gitlab.ci.image.forbidden_tags", setting.Toggle{Enabled: true}, func(doc *document.Document) (any, error) {
				got = doc.Environment
				return image.ForbiddenTagsInput(nil, setting.ForbiddenTags{}), nil
			})
			in := analyzer.Input{Log: zerolog.Nop(), Files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  script: x\n")}}, Environment: tt.environment}
			_, err := withFile("").Run(t.Context(), in, []check.Control{{Name: "ci.image", Checks: []check.Check{read}}})
			require.NoError(t, err)
			assert.Equal(t, tt.environment, got)
		})
	}
}
