package gitlab

import (
	"io/fs"
	"maps"
	"slices"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

type unreadable struct{ fstest.MapFS }

func (unreadable) ReadFile(name string) ([]byte, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs     []model.Job
		includes []model.IncludeEntry
		missing  int
		failed   []string
		error    string
	}
	tests := []struct {
		name  string
		path  string
		files fs.FS
		want  want
	}{
		{
			name:  "jobs of the CI file and its include:local files",
			path:  ".gitlab-ci.yml",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: [a.yml, b.yml]\nbuild:\n  image: node:22\n")}, "a.yml": {Data: []byte("lint: {}\n")}},
			want: want{
				jobs: []model.Job{
					{Name: "lint", Plumber: model.JobFacts{File: "a.yml", Line: 1, InheritDefaultImage: true, Origin: model.Hardcoded}},
					{Name: "build", Plumber: model.JobFacts{File: ".gitlab-ci.yml", Line: 2, InheritDefaultImage: true, Origin: model.Hardcoded, Keywords: []string{"image"}}, Image: &model.Image{Name: "node:22", Plumber: model.ImageFacts{File: ".gitlab-ci.yml", Line: 3}}},
				},
				includes: []model.IncludeEntry{entry(model.NewIncludeEntry("local", "a.yml", ""), ".gitlab-ci.yml", 1), entry(model.NewIncludeEntry("local", "b.yml", ""), ".gitlab-ci.yml", 1)},
				missing:  1,
			},
		},
		{
			name:  "an include that fails to be read is told apart from a missing one",
			path:  ".gitlab-ci.yml",
			files: unreadableInclude{fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: a.yml\n")}}},
			want: want{
				jobs: []model.Job{}, failed: []string{"a.yml"},
				includes: []model.IncludeEntry{entry(model.NewIncludeEntry("local", "a.yml", ""), ".gitlab-ci.yml", 1)},
			},
		},
		{
			name:  "a path that isn't valid counts as missing",
			path:  ".gitlab-ci.yml",
			files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("include: ../a.yml\n")}},
			want: want{
				jobs: []model.Job{}, missing: 1,
				includes: []model.IncludeEntry{entry(model.NewIncludeEntry("local", "../a.yml", ""), ".gitlab-ci.yml", 1)},
			},
		},
		{name: "no CI file is a configuration without a job", path: "ci.yml", files: fstest.MapFS{}, want: want{jobs: []model.Job{}, includes: []model.IncludeEntry{}}},
		{name: "invalid YAML", path: ".gitlab-ci.yml", files: fstest.MapFS{".gitlab-ci.yml": {Data: []byte("build: [\n")}}, want: want{error: "parse .gitlab-ci.yml"}},
		{name: "unreadable", path: ".gitlab-ci.yml", files: unreadable{}, want: want{error: "read .gitlab-ci.yml: open .gitlab-ci.yml: permission denied"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, unread, err := Load(tt.files, tt.path)
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.path, in.CI.Plumber.Path)
			assert.Equal(t, tt.want.jobs, in.CI.Jobs)
			assert.Equal(t, tt.want.includes, in.CI.Includes)
			assert.Equal(t, tt.want.missing, unread.missing)
			assert.ElementsMatch(t, tt.want.failed, slices.Collect(maps.Keys(unread.failed)))
		})
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs     []model.Job
		includes []model.IncludeEntry
		error    string
	}
	tests := []struct {
		name     string
		pipeline *model.Pipeline
		vars     map[string]model.Variable
		want     want
	}{
		{
			name: "included jobs in their file, read includes only, CI/CD variables expanded",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("own:\n  image: $R/o:1\n")}},
				Merged:     []byte("own:\n  image: $R/o:1\nx:\n  image: x:1\n"),
				Includes: []model.ResolvedInclude{
					{Type: "file", Location: "/x.yml", Ref: "t/x@1.0", Plumber: model.ResolvedIncludeFacts{ReportedFile: "https://h/o/l/-/blob/s/x.yml", Origin: model.Origin{Kind: "project", Location: "/x.yml"}, Data: []byte("x:\n  image: x:1\n")}},
					{Type: "template", Location: "Gone.yml", Plumber: model.ResolvedIncludeFacts{ReportedFile: "gone.yml", Err: fs.ErrNotExist}},
				},
			},
			vars: map[string]model.Variable{"R": {Value: "r"}},
			want: want{jobs: []model.Job{
				{Name: "own", Plumber: model.JobFacts{File: "ci.yml", Line: 1, InheritDefaultImage: true, Origin: model.Hardcoded, Keywords: []string{"image"}}, Image: &model.Image{Name: "r/o:1", Plumber: model.ImageFacts{File: "ci.yml", Line: 2}}},
				{
					Name: "x", Plumber: model.JobFacts{File: "https://h/o/l/-/blob/s/x.yml", Line: 1, InheritDefaultImage: true, Origin: "project", Include: "/x.yml", InInclude: true, Keywords: []string{"image"}}, Image: &model.Image{Name: "x:1", Plumber: model.ImageFacts{File: "https://h/o/l/-/blob/s/x.yml", Line: 2}},
				},
			}, includes: []model.IncludeEntry{model.NewIncludeEntry("project", "/x.yml", "t/x@1.0"), model.NewIncludeEntry("template", "Gone.yml", "")}},
		},
		{
			name: "a component's job named by an input the project gives",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("include:\n  component: $CI_SERVER_FQDN/g/c/scan@1\n  inputs: {job_name: sast}\nsast:\n  stage: s\n")}},
				Merged:     []byte("sast:\n  stage: s\n  script: [x]\n"),
				Includes: []model.ResolvedInclude{{
					Type: "component", Location: "gitlab.com/g/c/scan@1", Plumber: model.ResolvedIncludeFacts{ReportedFile: "gitlab.com/g/c/scan@1", Origin: model.Origin{Kind: "component", Location: "gitlab.com/g/c/scan@1"}, Data: []byte("spec:\n  inputs:\n    job_name: {default: scan}\n---\n\"$[[ inputs.job_name ]]\":\n  script: [x]\n")},
				}},
			},
			want: want{jobs: []model.Job{{
				Name: "sast", Plumber: model.JobFacts{File: "ci.yml", Line: 4, InheritDefaultImage: true, Origin: "component", Include: "gitlab.com/g/c/scan@1", Overrides: []string{"stage"}, InInclude: true, Scripts: []model.Script{{Text: "x", File: "gitlab.com/g/c/scan@1", Line: 6}}, Keywords: []string{"script", "stage"}},
			}}, includes: []model.IncludeEntry{entry(model.NewIncludeEntry("component", "gitlab.com/g/c/scan@1", ""), "ci.yml", 2)}},
		},
		{
			name: "a file of the same project included as a project file: its job is overridden",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("include:\n  project: g/p\n  ref: v1\n  file: /t.yml\nx:\n  stage: s\n")}},
				Merged:     []byte("x:\n  stage: s\n  script: [x]\n"),
				Includes: []model.ResolvedInclude{{
					Type: "file", Location: "/t.yml", Project: "g/p", Ref: "v1", Plumber: model.ResolvedIncludeFacts{ReportedFile: "t.yml", InProject: true, Origin: model.Origin{Kind: "project", Location: "/t.yml", Project: "g/p", Ref: "v1"}, Data: []byte("x:\n  script: [x]\n")},
				}},
			},
			want: want{jobs: []model.Job{{
				Name: "x", Plumber: model.JobFacts{File: "ci.yml", Line: 5, InheritDefaultImage: true, Origin: "project", Include: "/t.yml", Project: "g/p", Overrides: []string{"stage"}, InInclude: true, Scripts: []model.Script{{Text: "x", File: "t.yml", Line: 2}}, Keywords: []string{"script", "stage"}},
			}}, includes: []model.IncludeEntry{entry(fromProject("g/p", "/t.yml", "v1"), "ci.yml", 3)}},
		},
		{
			name: "a remote file with its hash",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("include:\n  remote: https://x/a.yml\n  integrity: sha256-a\n")}},
				Merged:     []byte("{}\n"),
				Includes: []model.ResolvedInclude{{
					Type: "remote", Location: "https://x/a.yml", Plumber: model.ResolvedIncludeFacts{ReportedFile: "https://x/a.yml", Origin: model.Origin{Kind: "remote", Location: "https://x/a.yml"}, Data: []byte("{}\n")},
				}},
			},
			want: want{jobs: []model.Job{}, includes: []model.IncludeEntry{
				func() model.IncludeEntry {
					inc := entry(model.NewIncludeEntry("remote", "https://x/a.yml", ""), "ci.yml", 2)
					inc.Integrity = "sha256-a"
					return inc
				}(),
			}},
		},
		{
			name: "an include pinned in a project file, with its entry and its collision",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("include: ci/a.yml\n")}},
				Merged:     []byte("{}\n"),
				Includes: []model.ResolvedInclude{
					{Type: "local", Location: "/ci/a.yml", Plumber: model.ResolvedIncludeFacts{ReportedFile: "ci/a.yml", InProject: true, Origin: model.Origin{Kind: "local", Location: "/ci/a.yml"}, Data: []byte("include:\n  project: g/lib\n  ref: v1\n  file: /t.yml\n")}},
					{Type: "file", Location: "/t.yml", Project: "g/lib", Ref: "v1", Plumber: model.ResolvedIncludeFacts{Branch: true, Tag: true, ReportedFile: "https://h/g/lib/-/blob/s/t.yml", Origin: model.Origin{Kind: "project", Location: "/t.yml", Project: "g/lib", Ref: "v1"}, Data: []byte("{}\n")}},
				},
			},
			want: want{jobs: []model.Job{}, includes: []model.IncludeEntry{
				entry(model.NewIncludeEntry("local", "/ci/a.yml", ""), "ci.yml", 1),
				func() model.IncludeEntry {
					inc := entry(fromProject("g/lib", "/t.yml", "v1"), "ci/a.yml", 3)
					inc.Plumber.Branch, inc.Plumber.Tag = true, true
					return inc
				}(),
			}},
		},
		{
			name: "an include pinned in a file of the same project included as a project file",
			pipeline: &model.Pipeline{
				ConfigPath: "ci.yml",
				Files:      fstest.MapFS{"ci.yml": {Data: []byte("include:\n  project: g/p\n  ref: v1\n  file: /t.yml\n")}},
				Merged:     []byte("{}\n"),
				Includes: []model.ResolvedInclude{
					{Type: "file", Location: "/t.yml", Project: "g/p", Ref: "v1", Plumber: model.ResolvedIncludeFacts{ReportedFile: "t.yml", InProject: true, Origin: model.Origin{Kind: "project", Location: "/t.yml", Project: "g/p", Ref: "v1"}, Data: []byte("include:\n  project: g/lib\n  ref: v2\n  file: /n.yml\n")}},
					{Type: "file", Location: "/n.yml", Project: "g/lib", Ref: "v2", Plumber: model.ResolvedIncludeFacts{ReportedFile: "https://h/g/lib/-/blob/s/n.yml", Origin: model.Origin{Kind: "project", Location: "/n.yml", Project: "g/lib", Ref: "v2"}, Data: []byte("{}\n")}},
				},
			},
			want: want{jobs: []model.Job{}, includes: []model.IncludeEntry{
				entry(fromProject("g/p", "/t.yml", "v1"), "ci.yml", 3),
				entry(fromProject("g/lib", "/n.yml", "v2"), "t.yml", 3),
			}},
		},
		{
			name:     "main file missing",
			pipeline: &model.Pipeline{ConfigPath: "ci.yml", Files: fstest.MapFS{}, Merged: []byte("x: {}\n")},
			want:     want{jobs: []model.Job{{Name: "x", Plumber: model.JobFacts{InheritDefaultImage: true}}}, includes: []model.IncludeEntry{}},
		},
		{
			name:     "main file unreadable",
			pipeline: &model.Pipeline{ConfigPath: "ci.yml", Files: unreadable{}},
			want:     want{error: "read ci.yml: open ci.yml: permission denied"},
		},
		{
			name:     "invalid main file",
			pipeline: &model.Pipeline{ConfigPath: "ci.yml", Files: fstest.MapFS{"ci.yml": {Data: []byte("x: [\n")}}},
			want:     want{error: "parse ci.yml"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			doc, err := Resolve(tt.pipeline, tt.vars)
			if tt.want.error != "" {
				require.ErrorContains(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.jobs, doc.CI.Jobs)
			assert.Equal(t, tt.want.includes, doc.CI.Includes)
		})
	}
}

func entry(inc model.IncludeEntry, file string, line int) model.IncludeEntry {
	inc.Plumber.File, inc.Plumber.Line = file, line
	return inc
}

func fromProject(project, location, ref string) model.IncludeEntry {
	inc := model.NewIncludeEntry("project", location, ref)
	inc.Project = project
	return inc
}
