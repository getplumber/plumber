//go:build cli && corpus

package corpus

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReadOldFindings(t *testing.T) {
	t.Parallel()
	type want struct {
		findings []finding
		err      bool
	}
	tests := []struct {
		name   string
		report string
		want   want
	}{
		{
			name: "a job finding gets its file and line from the url",
			report: `{"imageForbiddenTagsResult": {"issues": [{"code": "ISSUE-103", "job": "build",
				"url": "https://gitlab.com/g/p/-/blob/082ea93e/ci/my%20jobs.yml#L12"}]}}`,
			want: want{findings: []finding{{code: "ISSUE-103", job: "build", file: "ci/my jobs.yml", line: 12}}},
		},
		{
			name:   "a finding with no url has no file, and its code is the new one",
			report: `{"imageAuthorizedSourcesResult": {"issues": [{"code": "ISSUE-101", "job": ".base"}]}}`,
			want:   want{findings: []finding{{code: "GL-CI-IMAGE-1", job: ".base"}}},
		},
		{
			name:   "a project finding has no job",
			report: `{"tagProtectionResult": {"issues": [{"code": "ISSUE-510"}]}}`,
			want:   want{findings: []finding{{code: "ISSUE-510"}}},
		},
		{
			name: "only the issues of a result block count",
			report: `{"plumberScore": {"bestFix": {"code": "ISSUE-103"}, "codeLosses": [{"code": "ISSUE-103"}]},
				"pathBlocks": [{"findings": [{"code": "ISSUE-103"}]}],
				"branchProtectionResult": {"data": [], "issues": [{"code": "ISSUE-501"}]},
				"ciMissing": false}`,
			want: want{findings: []finding{{code: "ISSUE-501"}}},
		},
		{
			name:   "an issue without an ISSUE code is left out",
			report: `{"mrSettingsResult": {"issues": [{"code": "", "job": "x"}]}}`,
			want:   want{findings: []finding{}},
		},
		{
			name:   "a url without a line keeps the file",
			report: `{"imageForbiddenTagsResult": {"issues": [{"code": "ISSUE-102", "job": "a", "url": "https://h/g/p/-/blob/sha/.gitlab-ci.yml"}]}}`,
			want:   want{findings: []finding{{code: "ISSUE-102", job: "a", file: ".gitlab-ci.yml"}}},
		},
		{
			name:   "a report that isn't JSON",
			report: `nope`,
			want:   want{err: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readOldFindings(corpusCase{}, []byte(tt.report), map[string]string{"ISSUE-101": "GL-CI-IMAGE-1"}, gitlabPlace)
			assert.Equal(t, tt.want.err, err != nil, "error: %v", err)
			if !tt.want.err {
				assert.ElementsMatch(t, tt.want.findings, got)
			}
		})
	}
}

func TestNewCodes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		provider string
		want     string
	}{
		{provider: providerGitHub, want: "GH-WORKFLOW-CONTAINER-1"},
		{provider: providerGitLab, want: "GL-CI-IMAGE-2"},
	}
	for _, tt := range tests {
		t.Run(tt.provider, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, newCodes(tt.provider)["ISSUE-102"])
		})
	}
}

func TestReadV1Findings(t *testing.T) {
	t.Parallel()
	type want struct {
		findings []finding
		err      bool
	}
	tests := []struct {
		name   string
		report string
		want   want
	}{
		{
			name: "every finding",
			report: `{"findings": [
				{"code": "ISSUE-103", "analyzer": "gitlab", "file": ".gitlab-ci.yml", "line": 3, "job": "build"},
				{"code": "ISSUE-102", "file": ".gitlab-ci.yml", "line": 9, "job": "test"}]}`,
			want: want{findings: []finding{
				{code: "ISSUE-103", job: "build", file: ".gitlab-ci.yml", line: 3},
				{code: "ISSUE-102", job: "test", file: ".gitlab-ci.yml", line: 9},
			}},
		},
		{name: "no finding", report: `{"findings": []}`, want: want{findings: []finding{}}},
		{name: "a report that isn't JSON", report: `{`, want: want{err: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := readV1Findings([]byte(tt.report))
			assert.Equal(t, tt.want.err, err != nil, "error: %v", err)
			if !tt.want.err {
				assert.ElementsMatch(t, tt.want.findings, got)
			}
		})
	}
}

func TestCIJobs(t *testing.T) {
	t.Parallel()
	type want struct {
		jobs map[string]bool
		err  bool
	}
	tests := []struct {
		name string
		file string
		want want
	}{
		{
			name: "every top-level key",
			file: "include:\n  - local: a.yml\n.base: &base\n  image: x\nbuild:\n  <<: *base\n  script: [make]\n",
			want: want{jobs: map[string]bool{"include": true, ".base": true, "build": true}},
		},
		{name: "an empty file", file: "", want: want{jobs: map[string]bool{}}},
		{name: "a file that isn't a mapping", file: "- a\n- b\n", want: want{err: true}},
		{name: "a file that isn't YAML", file: "a: [b\n", want: want{err: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ciJobs([]byte(tt.file))
			assert.Equal(t, tt.want.err, err != nil, "error: %v", err)
			if !tt.want.err {
				assert.Equal(t, tt.want.jobs, got)
			}
		})
	}
}

func TestSplitURL(t *testing.T) {
	t.Parallel()
	type want struct {
		page string
		line int
	}
	tests := []struct {
		name string
		raw  string
		want want
	}{
		{name: "a line", raw: "https://h/o/r/blob/v1/a%20b.yml#L12", want: want{page: "https://h/o/r/blob/v1/a b.yml", line: 12}},
		{name: "no line", raw: "https://h/o/r", want: want{page: "https://h/o/r"}},
		{name: "a fragment that isn't a line", raw: "https://h/o/r#Lx", want: want{page: "https://h/o/r"}},
		{name: "no url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			page, line := splitURL(tt.raw)
			assert.Equal(t, tt.want, want{page: page, line: line})
		})
	}
}

func TestGitlabPlace(t *testing.T) {
	t.Parallel()
	type want struct {
		id, file string
	}
	tests := []struct {
		name string
		job  string
		page string
		want want
	}{
		{name: "a file", job: "build a/b", page: "https://h/g/p/-/blob/sha/ci/a.yml", want: want{id: "build a/b", file: "ci/a.yml"}},
		{name: "a page that isn't a file", job: "build", page: "https://h/g/p/-/settings", want: want{id: "build"}},
		{name: "no page", job: "build", want: want{id: "build"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, file := gitlabPlace(corpusCase{}, tt.job, tt.page)
			assert.Equal(t, tt.want, want{id: id, file: file})
		})
	}
}

func TestGithubPlace(t *testing.T) {
	t.Parallel()
	type want struct {
		id, file string
	}
	row := corpusCase{repo: "https://github.com/o/r", tag: "v1.0"}
	const imported = "https://github.com/a/b/blob/33ca3be6/action.yml"
	tests := []struct {
		name string
		job  string
		page string
		want want
	}{
		{
			name: "a file of the analyzed repository is a path, and the job loses its workflow",
			job:  "ci/build",
			page: "https://github.com/o/r/blob/v1.0/.github/workflows/ci.yml",
			want: want{id: "build", file: ".github/workflows/ci.yml"},
		},
		{name: "a file of another repository is a URL", job: "ci/build", page: imported, want: want{id: "build", file: imported}},
		{name: "a page that isn't a file", page: "https://github.com/o/r/settings"},
		{name: "no page", job: "build", want: want{id: "build"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			id, file := githubPlace(row, tt.job, tt.page)
			assert.Equal(t, tt.want, want{id: id, file: file})
		})
	}
}

func TestFindingKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name    string
		finding finding
		want    want
	}{
		{name: "a project finding", finding: finding{code: "ISSUE-510"}, want: want{key: "ISSUE-510"}},
		{name: "a job with no file", finding: finding{code: "ISSUE-701", job: "build"}, want: want{key: `ISSUE-701 "build"`}},
		{name: "a file with no job", finding: finding{code: "ISSUE-423", file: "ci.yml"}, want: want{key: "ISSUE-423 ci.yml:0"}},
		{name: "a job and its line", finding: finding{code: "ISSUE-701", job: "build", file: "ci.yml", line: 4}, want: want{key: `ISSUE-701 "build" ci.yml:4`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, tt.finding.key())
		})
	}
}

func TestGroupIncludes(t *testing.T) {
	t.Parallel()
	type want struct {
		findings []finding
	}
	tests := []struct {
		name     string
		findings []finding
		want     want
	}{
		{
			name:     "a job of the project's CI file keeps its file and line",
			findings: []finding{{code: "ISSUE-103", job: "build", file: ".gitlab-ci.yml", line: 4}},
			want:     want{findings: []finding{{code: "ISSUE-103", job: "build", file: ".gitlab-ci.yml", line: 4}}},
		},
		{
			name:     "a job from an include keeps its code and job",
			findings: []finding{{code: "ISSUE-103", job: "rspec", file: "ci/rspec.yml", line: 30}},
			want:     want{findings: []finding{{code: "ISSUE-103", job: "rspec"}}},
		},
		{
			name:     "a finding with no job keeps its code",
			findings: []finding{{code: "ISSUE-510", file: ".gitlab-ci.yml", line: 7}},
			want:     want{findings: []finding{{code: "ISSUE-510"}}},
		},
		{name: "no finding", want: want{findings: []finding{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.findings, groupIncludes(tt.findings, map[string]bool{"build": true}))
		})
	}
}

func TestCountFindings(t *testing.T) {
	t.Parallel()
	type want struct {
		counts map[string]int
	}
	tests := []struct {
		name     string
		findings []finding
		want     want
	}{
		{
			name:     "findings with one key are counted",
			findings: []finding{{code: "ISSUE-103", job: "a"}, {code: "ISSUE-103", job: "a"}, {code: "ISSUE-102", job: "a"}},
			want:     want{counts: map[string]int{`ISSUE-103 "a"`: 2, `ISSUE-102 "a"`: 1}},
		},
		{name: "no finding", want: want{counts: map[string]int{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.counts, countFindings(tt.findings))
		})
	}
}

func TestGroupImports(t *testing.T) {
	t.Parallel()
	type want struct {
		findings []finding
	}
	const workflow, imported, local = ".github/workflows/ci.yml", "https://github.com/a/b/blob/33ca3be6/action.yml", ".github/actions/x/action.yml"
	tests := []struct {
		name     string
		findings []finding
		want     want
	}{
		{
			name: "every finding of a workflow stays",
			findings: []finding{
				{code: "ISSUE-701", job: "build", file: workflow, line: 4},
				{code: "ISSUE-701", job: "build", file: workflow, line: 4},
			},
			want: want{findings: []finding{
				{code: "ISSUE-701", job: "build", file: workflow, line: 4},
				{code: "ISSUE-701", job: "build", file: workflow, line: 4},
			}},
		},
		{
			name: "an imported line counts once for all its jobs",
			findings: []finding{
				{code: "ISSUE-713", job: "a", file: imported, line: 10},
				{code: "ISSUE-713", job: "b", file: imported, line: 10},
				{code: "ISSUE-713", job: "a", file: imported, line: 17},
				{code: "ISSUE-701", job: "a", file: imported, line: 10},
			},
			want: want{findings: []finding{
				{code: "ISSUE-713", file: imported, line: 10},
				{code: "ISSUE-713", file: imported, line: 17},
				{code: "ISSUE-701", file: imported, line: 10},
			}},
		},
		{
			name: "a local action is an import",
			findings: []finding{
				{code: "ISSUE-713", job: "a", file: local, line: 3},
				{code: "ISSUE-713", job: "b", file: local, line: 3},
			},
			want: want{findings: []finding{{code: "ISSUE-713", file: local, line: 3}}},
		},
		{
			name:     "a project finding stays",
			findings: []finding{{code: "ISSUE-510"}, {code: "ISSUE-510"}},
			want:     want{findings: []finding{{code: "ISSUE-510"}, {code: "ISSUE-510"}}},
		},
		{name: "no finding"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.findings, groupImports(tt.findings))
		})
	}
}
