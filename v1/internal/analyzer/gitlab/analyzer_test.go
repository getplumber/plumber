package gitlab

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"testing"
	"testing/fstest"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/provider"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

type gitlabForge struct {
	forge

	pipeline *model.Pipeline
	err      error
}

func (g gitlabForge) Pipeline(context.Context) (*model.Pipeline, error) {
	return g.pipeline, g.err
}

func withFile(file string) Analyzer {
	s := configgitlab.Default()
	s.CIFile = file
	return New(s)
}

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := New(configgitlab.Default())
	assert.Equal(t, "gitlab", a.Name())
	assert.Equal(t, "gitlab", a.Provider())
	assert.Empty(t, a.Paths())
	assert.Equal(t, controls(configgitlab.Default()), a.Controls())
}

func TestAnalyzerFlags(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []analyzer.Flag{{
		Name:        "ci-file",
		Key:         "gitlab.ci_file",
		Usage:       "With --offline, the GitLab CI `file` to read (default: .gitlab-ci.yml)",
		OfflineOnly: "a remote run reads the CI file the GitLab project names",
	}}, Analyzer{}.Flags())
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

func resolved(merged string, includes ...model.Include) *model.Pipeline {
	return &model.Pipeline{
		ConfigPath: ".gitlab-ci.yml",
		Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: ci/a.yml\nown:\n  image: $REG/own:1\n")}},
		Merged:     []byte(merged),
		Includes:   includes,
		Variables:  map[string]model.Variable{"REG": {Value: "r.example.com"}},
	}
}

const functionsCI = "build:\n  image: b@sha256:0\n  run:\n    - func: registry.gitlab.com/acme/tools/greet:1\n" +
	"    - func: ./local\n    - func: registry.gitlab.com/other/greet:1\n"

func TestAnalyzerRun(t *testing.T) {
	t.Parallel()
	type want struct {
		error    string
		findings []string
		logs     []string
		noLogs   []string
	}
	tests := []struct {
		name     string
		file     string
		files    fs.FS
		provider provider.Provider
		want     want
	}{
		{
			name: "resolved pipeline: an included job points at its file, variables expanded",
			provider: gitlabForge{forge: "gitlab", pipeline: resolved(
				"own:\n  image: r.example.com/own:1\nlint:\n  image: l:latest\ngone:\n  image: g:1\n",
				model.Include{Type: "local", Location: "ci/a.yml", File: "ci/a.yml", Data: []byte("\n\nlint:\n  image: l:latest\n")},
				model.Include{Type: "remote", Location: "https://x/g.yml", Err: errors.New("read https://x/g.yml: 404 Not Found")},
			)},
			want: want{
				findings: []string{
					"ISSUE-101 own .gitlab-ci.yml:3 r.example.com/own:1", "ISSUE-103 own .gitlab-ci.yml:3 r.example.com/own:1",
					"ISSUE-102 lint ci/a.yml:4 l:latest",
					"ISSUE-103 lint ci/a.yml:4 l:latest",
					"ISSUE-103 gone .gitlab-ci.yml:0 g:1",
				},
				logs: []string{"gitlab: the remote include https://x/g.yml isn't read, so its jobs point at .gitlab-ci.yml: read https://x/g.yml: 404 Not Found"},
			},
		},
		{
			name: "a finding points at the file of the line that fails: the image's, or the default's",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: base.yml\nown:\n  extends: .base\nbare:\n  script: [x]\n")}},
				Merged:     []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\nown:\n  extends: .base\n  image: b:latest\nbare:\n  script: [x]\n"),
				Includes:   []model.Include{{Type: "local", File: "base.yml", Data: []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\n")}},
			}},
			want: want{findings: []string{
				"ISSUE-102 own base.yml:4 b:latest", "ISSUE-103 own base.yml:4 b:latest",
				"ISSUE-102 bare base.yml:2 d:latest", "ISSUE-103 bare base.yml:2 d:latest",
			}},
		},
		{
			name: "lint fails: the files of the repository, and a warning",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				ConfigPath: "ci/main.yml",
				Files: fstest.MapFS{
					"ci/main.yml": {Data: []byte("include:\n  - local: ci/a.yml\n  - template: Jobs/SAST.gitlab-ci.yml\n")},
					"ci/a.yml":    {Data: []byte("lint:\n  image: l:latest\n")},
				},
				LintError: errors.New("the lint API failed: 403 Forbidden"),
			}},
			want: want{
				findings: []string{"ISSUE-102 lint ci/a.yml:2 l:latest", "ISSUE-103 lint ci/a.yml:2 l:latest"},
				logs: []string{"gitlab: the resolved pipeline isn't read (the lint API failed: 403 Forbidden), so the run reads ci/main.yml " +
					"and its include:local files, and 1 include of ci/main.yml isn't in the repository and isn't read"},
			},
		},
		{
			name: "functions: the project's own group is trusted, online, even when lint fails",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				Project:    model.Project{Path: "acme/app", Host: "gitlab.com", RegistryHost: "registry.gitlab.com"},
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte(functionsCI)}},
				LintError:  errors.New("x"),
			}},
			want: want{findings: []string{"ISSUE-415 build .gitlab-ci.yml:6 "}},
		},
		{
			name:  "functions offline: no project, so no group to trust",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte(functionsCI)}},
			want:  want{findings: []string{"ISSUE-415 build .gitlab-ci.yml:4 ", "ISSUE-415 build .gitlab-ci.yml:6 "}},
		},
		{
			name: "lint fails, every include in the repository",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build:\n  image: b@sha256:0\n")}},
				LintError:  errors.New("x"),
			}},
			want: want{logs: []string{"so the run reads .gitlab-ci.yml and its include:local files\n"}},
		},
		{
			name:     "the pipeline can't be read",
			provider: gitlabForge{forge: "gitlab", err: errors.New("project g/p not found")},
			want:     want{error: "project g/p not found"},
		},
		{name: "a provider with no resolved pipeline", provider: forge("gitlab"), want: want{error: "gitlab gives no resolved pipeline"}},
		{
			name: "invalid resolved pipeline",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml", Files: fstest.MapFS{}, Merged: []byte("x: [\n"),
			}},
			want: want{error: "the resolved pipeline: parse .gitlab-ci.yml"},
		},
		{
			name: "main file unreadable",
			provider: gitlabForge{forge: "gitlab", pipeline: &model.Pipeline{
				ConfigPath: ".gitlab-ci.yml", Files: unreadable{}, Merged: []byte("a: {}\n"),
			}},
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
					"ISSUE-102 build .gitlab-ci.yml:5 b:latest",
					"ISSUE-103 build .gitlab-ci.yml:5 b:latest",
					"ISSUE-102 vet ci/b.yml:3 v:latest",
					"ISSUE-103 vet ci/b.yml:3 v:latest",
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
			want: want{logs: []string{"gitlab: offline, 8 includes of ci/main.yml aren't in the repository and aren't read"}},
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
			in := analyzer.Input{Log: zerolog.New(zerolog.ConsoleWriter{Out: &logs, NoColor: true, PartsExclude: []string{zerolog.TimestampFieldName}}), Files: tt.files, Provider: tt.provider}
			findings, err := withFile(tt.file).Run(t.Context(), in, controls(configgitlab.Default()))
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
			} else {
				require.NoError(t, err)
			}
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
