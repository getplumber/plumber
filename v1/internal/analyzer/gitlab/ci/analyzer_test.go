package ci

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
	"github.com/getplumber/plumber/v1/internal/provider"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
	"github.com/getplumber/plumber/v1/pkg/config"
)

type forge string

func (f forge) Name() string                                 { return string(f) }
func (forge) Files(context.Context, []string) (fs.FS, error) { return fstest.MapFS{}, nil }
func (forge) Close() error                                   { return nil }

type gitlabForge struct {
	forge

	pipeline *providergitlab.Pipeline
	err      error
}

func (g gitlabForge) Pipeline(context.Context) (*providergitlab.Pipeline, error) {
	return g.pipeline, g.err
}

func TestAnalyzerNames(t *testing.T) {
	t.Parallel()
	a := Analyzer{}
	assert.Equal(t, "gitlab-ci", a.Name())
	assert.Equal(t, "gitlab", a.Block())
	assert.Empty(t, a.Paths())
	assert.Equal(t, controls(config.Default().Gitlab), a.Controls(config.Default()))
}

func TestAnalyzerApplies(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		file string
		in   analyzer.Input
		want bool
	}{
		{name: "offline, CI file", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}, want: true},
		{name: "offline, no CI file", in: analyzer.Input{Files: fstest.MapFS{".github/workflows/ci.yml": {}}}},
		{name: "offline, the CI file named", file: "./ci/main.yml", in: analyzer.Input{Files: fstest.MapFS{"ci/main.yml": {}}}, want: true},
		{name: "offline, the CI file named isn't there", file: "ci/main.yml", in: analyzer.Input{Files: fstest.MapFS{".gitlab-ci.yml": {}}}},
		{name: "GitLab", in: analyzer.Input{Provider: forge("gitlab")}, want: true},
		{name: "GitHub", in: analyzer.Input{Provider: forge("github")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Analyzer{File: tt.file}.Applies(tt.in))
		})
	}
}

func resolved(merged string, includes ...providergitlab.Include) *providergitlab.Pipeline {
	return &providergitlab.Pipeline{
		ConfigPath: ".gitlab-ci.yml",
		Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: ci/a.yml\nown:\n  image: $REG/own:1\n")}},
		Merged:     []byte(merged),
		Includes:   includes,
		Variables:  map[string]providergitlab.Variable{"REG": {Value: "r.example.com"}},
	}
}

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
				providergitlab.Include{Type: "local", Location: "ci/a.yml", File: "ci/a.yml", Data: []byte("\n\nlint:\n  image: l:latest\n")},
				providergitlab.Include{Type: "remote", Location: "https://x/g.yml", Err: errors.New("read https://x/g.yml: 404 Not Found")},
			)},
			want: want{
				findings: []string{
					"ISSUE-103 own .gitlab-ci.yml:3 r.example.com/own:1",
					"ISSUE-102 lint ci/a.yml:4 l:latest",
					"ISSUE-103 lint ci/a.yml:4 l:latest",
					"ISSUE-103 gone .gitlab-ci.yml:0 g:1",
				},
				logs: []string{"gitlab-ci: the remote include https://x/g.yml isn't read, so its jobs point at .gitlab-ci.yml: read https://x/g.yml: 404 Not Found"},
			},
		},
		{
			name: "a finding points at the file of the line that fails: the image's, or the default's",
			provider: gitlabForge{forge: "gitlab", pipeline: &providergitlab.Pipeline{
				ConfigPath: ".gitlab-ci.yml",
				Files:      fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: base.yml\nown:\n  extends: .base\nbare:\n  script: [x]\n")}},
				Merged:     []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\nown:\n  extends: .base\n  image: b:latest\nbare:\n  script: [x]\n"),
				Includes:   []providergitlab.Include{{Type: "local", File: "base.yml", Data: []byte("default:\n  image: d:latest\n.base:\n  image: b:latest\n")}},
			}},
			want: want{findings: []string{
				"ISSUE-102 own base.yml:4 b:latest", "ISSUE-103 own base.yml:4 b:latest",
				"ISSUE-102 bare base.yml:2 d:latest", "ISSUE-103 bare base.yml:2 d:latest",
			}},
		},
		{
			name: "lint fails: the files of the repository, and a warning",
			provider: gitlabForge{forge: "gitlab", pipeline: &providergitlab.Pipeline{
				ConfigPath: "ci/main.yml",
				Files: fstest.MapFS{
					"ci/main.yml": {Data: []byte("include:\n  - local: ci/a.yml\n  - template: Jobs/SAST.gitlab-ci.yml\n")},
					"ci/a.yml":    {Data: []byte("lint:\n  image: l:latest\n")},
				},
				LintError: errors.New("the lint API failed: 403 Forbidden"),
			}},
			want: want{
				findings: []string{"ISSUE-102 lint ci/a.yml:2 l:latest", "ISSUE-103 lint ci/a.yml:2 l:latest"},
				logs: []string{"gitlab-ci: the resolved pipeline isn't read (the lint API failed: 403 Forbidden), so the run reads ci/main.yml " +
					"and its include:local files, and 1 include of ci/main.yml isn't in the repository and isn't read"},
			},
		},
		{
			name: "lint fails, every include in the repository",
			provider: gitlabForge{forge: "gitlab", pipeline: &providergitlab.Pipeline{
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
			provider: gitlabForge{forge: "gitlab", pipeline: &providergitlab.Pipeline{
				ConfigPath: ".gitlab-ci.yml", Files: fstest.MapFS{}, Merged: []byte("x: [\n"),
			}},
			want: want{error: "the resolved pipeline: parse .gitlab-ci.yml"},
		},
		{
			name: "main file unreadable",
			provider: gitlabForge{forge: "gitlab", pipeline: &providergitlab.Pipeline{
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
			want: want{logs: []string{"gitlab-ci: offline, 8 includes of ci/main.yml aren't in the repository and aren't read"}},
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
			findings, err := Analyzer{File: tt.file}.Run(t.Context(), in, controls(config.Default().Gitlab))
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
