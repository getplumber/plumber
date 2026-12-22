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
			name:   "a finding with no url has no file",
			report: `{"imageAuthorizedSourcesResult": {"issues": [{"code": "ISSUE-101", "job": ".base"}]}}`,
			want:   want{findings: []finding{{code: "ISSUE-101", job: ".base"}}},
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
			got, err := readOldFindings([]byte(tt.report))
			assert.Equal(t, tt.want.err, err != nil, "error: %v", err)
			if !tt.want.err {
				assert.ElementsMatch(t, tt.want.findings, got)
			}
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
				{"code": "ISSUE-103", "analyzer": "gitlab-ci", "file": ".gitlab-ci.yml", "line": 3, "job": "build"},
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

func TestCountFindings(t *testing.T) {
	t.Parallel()
	type want struct {
		counts map[string]string
	}
	own := map[string]bool{"build": true, ".base": true}
	tests := []struct {
		name     string
		findings []finding
		want     want
	}{
		{
			name:     "a job of the project's CI file keeps its file and line",
			findings: []finding{{code: "ISSUE-103", job: "build", file: ".gitlab-ci.yml", line: 4}},
			want:     want{counts: map[string]string{`ISSUE-103 "build" .gitlab-ci.yml:4`: "1"}},
		},
		{
			name:     "a job from an include keeps its code and job",
			findings: []finding{{code: "ISSUE-103", job: "rspec", file: ".gitlab-ci.yml", line: 2}},
			want:     want{counts: map[string]string{`ISSUE-103 "rspec"`: "1"}},
		},
		{
			name:     "a job with no file keeps its code and job",
			findings: []finding{{code: "ISSUE-101", job: ".base"}},
			want:     want{counts: map[string]string{`ISSUE-101 ".base"`: "1"}},
		},
		{
			name:     "a finding with no job keeps its code",
			findings: []finding{{code: "ISSUE-510"}, {code: "ISSUE-510", file: ".gitlab-ci.yml", line: 7}},
			want:     want{counts: map[string]string{"ISSUE-510": "2"}},
		},
		{
			name: "findings with one key are counted",
			findings: []finding{
				{code: "ISSUE-103", job: "rspec", file: ".gitlab-ci.yml", line: 2},
				{code: "ISSUE-103", job: "rspec", file: "ci/rspec.yml", line: 30},
				{code: "ISSUE-102", job: "rspec"},
			},
			want: want{counts: map[string]string{`ISSUE-103 "rspec"`: "2", `ISSUE-102 "rspec"`: "1"}},
		},
		{name: "no finding", findings: nil, want: want{counts: map[string]string{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.counts, countFindings(tt.findings, own))
		})
	}
}
