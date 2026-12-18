package model

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigRuns(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	type want struct {
		runs Runs
	}
	tests := []struct {
		name     string
		yaml     string
		included string
		merged   string
		job      string
		want     want
	}{
		{name: "an unknown job", yaml: "a:\n  script: x\n", job: "b"},
		{
			name: "own tags, trimmed and once",
			yaml: "a:\n  tags: [corp, \" corp \", \"\", ~, {x: 1}, linux]\n  script: x\n",
			job:  "a",
			want: want{Runs{Tags: []Keyword{{"corp", file, 2}, {"linux", file, 2}}, Keywords: []string{"script", "tags"}}},
		},
		{
			name: "default tags",
			yaml: "default:\n  tags:\n    - shared\na:\n  script: x\n",
			job:  "a",
			want: want{Runs{Tags: []Keyword{{"shared", file, 3}}, Keywords: []string{"script"}}},
		},
		{
			name: "no default tags when the job doesn't inherit them",
			yaml: "default:\n  tags: [shared]\na:\n  inherit:\n    default: [image]\n  script: x\n",
			job:  "a",
			want: want{Runs{Keywords: []string{"inherit", "script"}}},
		},
		{
			name: "tags, keywords and reports through extends",
			yaml: ".base:\n  tags: [corp]\n  secrets: {}\n  artifacts:\n    reports:\n      sast: x.json\na:\n  extends: .base\n  artifacts:\n    reports:\n      dotenv: e\n      sast: y\n",
			job:  "a",
			want: want{Runs{
				Tags:     []Keyword{{"corp", file, 2}},
				Keywords: []string{"artifacts", "extends", "secrets", "tags"},
				Reports:  []string{"dotenv", "sast"},
			}},
		},
		{
			name: "a reference",
			yaml: ".r:\n  tags: [corp]\n  reports: {junit: j}\na:\n  tags: !reference [.r, tags]\n  artifacts:\n    reports: !reference [.r, reports]\n",
			job:  "a",
			want: want{Runs{Tags: []Keyword{{"corp", file, 2}}, Keywords: []string{"artifacts", "tags"}, Reports: []string{"junit"}}},
		},
		{
			name: "references that don't resolve",
			yaml: "a:\n  artifacts: !reference [.x, y]\nb:\n  artifacts:\n    reports: !reference [.x, y]\n  parallel: !reference [.x, y]\n",
			job:  "b",
			want: want{Runs{Keywords: []string{"artifacts", "parallel"}}},
		},
		{
			name: "matrix combinations",
			yaml: "a:\n  parallel:\n    matrix:\n      - OS: [amd, arm]\n        N: 1\n        E: ~\n      - OS: [[x]]\n      - x\n",
			job:  "a",
			want: want{Runs{Keywords: []string{"parallel"}, Matrix: []map[string]string{{"N": "1", "OS": "amd"}, {"N": "1", "OS": "arm"}, {"OS": "x"}}}},
		},
		{
			name: "a matrix of more than 200 jobs",
			yaml: "a:\n  parallel:\n    matrix:\n      - A: [" + list(15) + "]\n        B: [" + list(15) + "]\n",
			job:  "a",
			want: want{Runs{Keywords: []string{"parallel"}}},
		},
		{name: "a parallel count", yaml: "a:\n  parallel: 3\n", job: "a", want: want{Runs{Keywords: []string{"parallel"}}}},
		{
			name:     "an included project",
			yaml:     "include:\n  - project: sec/ci\n    file: ci.yml\n",
			included: "scan:\n  script: x\n",
			job:      "scan",
			want:     want{Runs{Project: "sec/ci", Keywords: []string{"script"}}},
		},
		{
			name:     "resolved, the project and tags of the sources",
			yaml:     "include:\n  - project: sec/ci\n    file: ci.yml\n",
			included: "scan:\n  tags: [shared]\n  script: x\n",
			merged:   "scan:\n  script: x\n  tags: [shared]\n",
			job:      "scan",
			want:     want{Runs{Project: "sec/ci", Tags: []Keyword{{"shared", "ci.yml", 2}}, Keywords: []string{"script", "tags"}}},
		},
		{
			name:   "resolved, a tag the sources don't have",
			yaml:   "deploy:\n  extends: .x\n  tags: [corp]\n",
			merged: "deploy:\n  tags: [corp, extra]\n",
			job:    "deploy",
			want:   want{Runs{Tags: []Keyword{{"corp", file, 3}, {"extra", file, 1}}, Keywords: []string{"tags"}}},
		},
		{
			name:   "resolved, a job the sources don't have",
			yaml:   "a:\n  script: x\n",
			merged: "ghost:\n  tags: [x]\n",
			job:    "ghost",
			want:   want{Runs{Tags: []Keyword{{"x", file, 0}}, Keywords: []string{"tags"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var includes []Source
			if tt.included != "" {
				inc := Decode("ci.yml", []byte(tt.included))
				inc.Origin = Origin{Kind: "project", Location: "ci.yml", Project: "sec/ci"}
				includes = append(includes, inc)
			}
			c, err := Build(Decode(file, []byte(tt.yaml)), includes)
			if tt.merged != "" {
				c, err = Resolve(Decode(file, []byte(tt.yaml)), includes, []byte(tt.merged))
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{runs: c.Runs(tt.job)})
		})
	}
}

func list(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = strconv.Itoa(i)
	}
	return strings.Join(items, ", ")
}
