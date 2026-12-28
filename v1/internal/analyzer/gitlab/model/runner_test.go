package model

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigRunner(t *testing.T) {
	t.Parallel()
	const file = ".gitlab-ci.yml"
	type want struct {
		project  string
		tags     []Keyword
		unread   bool
		keywords []string
		reports  []string
		matrix   []map[string]string
	}
	tests := []struct {
		name     string
		yaml     string
		included string
		merged   string
		job      string
		want     want
	}{
		{
			name: "own tags, trimmed and once",
			yaml: "a:\n  tags: [corp, \" corp \", \"\", ~, {x: 1}, linux]\n  script: x\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}, {"linux", file, 2}}, keywords: []string{"script", "tags"}},
		},
		{
			name: "default tags",
			yaml: "default:\n  tags:\n    - shared\na:\n  script: x\n",
			job:  "a",
			want: want{tags: []Keyword{{"shared", file, 3}}, keywords: []string{"script"}},
		},
		{
			name: "no default tags when the job doesn't inherit them",
			yaml: "default:\n  tags: [shared]\na:\n  inherit:\n    default: [image]\n  script: x\n",
			job:  "a",
			want: want{keywords: []string{"inherit", "script"}},
		},
		{
			name: "tags, keywords and reports through extends",
			yaml: ".base:\n  tags: [corp]\n  secrets: {}\n  artifacts:\n    reports:\n      sast: x.json\na:\n  extends: .base\n  artifacts:\n    reports:\n      dotenv: e\n      sast: y\n",
			job:  "a",
			want: want{
				tags:     []Keyword{{"corp", file, 2}},
				keywords: []string{"artifacts", "extends", "secrets", "tags"},
				reports:  []string{"dotenv", "sast"},
			},
		},
		{
			name: "a reference",
			yaml: ".r:\n  tags: [corp]\n  reports: {junit: j}\na:\n  tags: !reference [.r, tags]\n  artifacts:\n    reports: !reference [.r, reports]\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}}, keywords: []string{"artifacts", "tags"}, reports: []string{"junit"}},
		},
		{
			name: "references that don't resolve",
			yaml: "a:\n  artifacts: !reference [.x, y]\nb:\n  artifacts:\n    reports: !reference [.x, y]\n  parallel: !reference [.x, y]\n",
			job:  "b",
			want: want{keywords: []string{"artifacts", "parallel"}},
		},
		{
			name: "matrix combinations",
			yaml: "a:\n  parallel:\n    matrix:\n      - OS: [amd, arm]\n        N: 1\n        E: ~\n      - OS: [[x]]\n      - x\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}, matrix: []map[string]string{{"N": "1", "OS": "amd"}, {"N": "1", "OS": "arm"}, {"OS": "x"}}},
		},
		{
			name: "no tags, and a base the file doesn't have",
			yaml: "a:\n  extends: .x\n",
			job:  "a",
			want: want{unread: true, keywords: []string{"extends"}},
		},
		{
			name: "own tags, and a base the file doesn't have",
			yaml: "a:\n  extends: .x\n  tags: [corp]\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 3}}, keywords: []string{"extends", "tags"}},
		},
		{
			name: "no own tag, and a base the file doesn't have",
			yaml: "a:\n  extends: .x\n  tags: []\n",
			job:  "a",
			want: want{keywords: []string{"extends", "tags"}},
		},
		{
			name: "the tags of a base that wins over the one the file doesn't have",
			yaml: ".b:\n  tags: [corp]\na:\n  extends: [.x, .b]\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}}, keywords: []string{"extends", "tags"}},
		},
		{
			name: "the tags of a base the missing one could win over",
			yaml: ".b:\n  tags: [corp]\na:\n  extends: [.b, .x]\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}}, unread: true, keywords: []string{"extends", "tags"}},
		},
		{
			name: "default tags that a missing base could replace",
			yaml: "default:\n  tags: [corp]\na:\n  extends: .x\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}}, unread: true, keywords: []string{"extends"}},
		},
		{
			name: "a reference among the tags that doesn't resolve",
			yaml: "a:\n  tags: [corp, !reference [.x, tags]]\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 2}}, unread: true, keywords: []string{"tags"}},
		},
		{
			name: "tags over the limit of items",
			yaml: nested(byAlias, "corp") + "a:\n  tags: *l8\n",
			job:  "a",
			want: want{tags: []Keyword{{"corp", file, 1}}, unread: true, keywords: []string{"tags"}},
		},
		{
			name: "aliases in the tags and the matrix",
			yaml: ".t: &tag corp\n.o: &os [amd, arm]\na:\n  tags: [*tag, $R]\n  parallel:\n    matrix:\n      - OS: [*os, x86]\n",
			job:  "a",
			want: want{
				tags: []Keyword{{"corp", file, 1}, {"$R", file, 4}}, keywords: []string{"parallel", "tags"},
				matrix: []map[string]string{{"OS": "amd"}, {"OS": "arm"}, {"OS": "x86"}},
			},
		},
		{
			name: "references in the matrix",
			yaml: ".m:\n  os: [amd, arm]\n  entry: {OS: x86}\na:\n  parallel:\n    matrix:\n      - OS: !reference [.m, os]\n      - !reference [.m, entry]\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}, matrix: []map[string]string{{"OS": "amd"}, {"OS": "arm"}, {"OS": "x86"}}},
		},
		{
			name: "a matrix that isn't a list",
			yaml: "a:\n  parallel:\n    matrix: {OS: amd}\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}},
		},
		{
			name: "nested aliases in the matrix",
			yaml: nested(byAlias, "1") + "a:\n  parallel:\n    matrix:\n      - A: *l8\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}},
		},
		{
			name: "aliases repeated over the variables and the entries of a matrix",
			yaml: nested(byAlias, "") + ".e: &e {A: *l3, B: *l3, C: *l3, D: 1}\na:\n  parallel:\n    matrix: [" + strings.Repeat("*e, ", 20) + "]\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}},
		},
		{
			name: "a matrix of 200 jobs",
			yaml: "a:\n  parallel:\n    matrix:\n      - A: [" + list(199) + "]\n      - B: 1\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}, matrix: append(each("A", 199), map[string]string{"B": "1"})},
		},
		{
			name: "entries that make more than 200 jobs together",
			yaml: "a:\n  parallel:\n    matrix:\n      - A: [" + list(199) + "]\n      - B: [1, 2]\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}},
		},
		{
			name: "a matrix of more than 200 jobs",
			yaml: "a:\n  parallel:\n    matrix:\n      - A: [" + list(15) + "]\n        B: [" + list(15) + "]\n",
			job:  "a",
			want: want{keywords: []string{"parallel"}},
		},
		{name: "a parallel count", yaml: "a:\n  parallel: 3\n", job: "a", want: want{keywords: []string{"parallel"}}},
		{
			name:     "an included project",
			yaml:     "include:\n  - project: sec/ci\n    file: ci.yml\n",
			included: "scan:\n  script: x\n",
			job:      "scan",
			want:     want{project: "sec/ci", keywords: []string{"script"}},
		},
		{
			name:     "resolved, the project and tags of the sources",
			yaml:     "include:\n  - project: sec/ci\n    file: ci.yml\n",
			included: "scan:\n  tags: [shared]\n  script: x\n",
			merged:   "scan:\n  script: x\n  tags: [shared]\n",
			job:      "scan",
			want:     want{project: "sec/ci", tags: []Keyword{{"shared", "ci.yml", 2}}, keywords: []string{"script", "tags"}},
		},
		{
			name:   "resolved, a tag the sources don't have",
			yaml:   "deploy:\n  extends: .x\n  tags: [corp]\n",
			merged: "deploy:\n  tags: [corp, extra]\n",
			job:    "deploy",
			want:   want{tags: []Keyword{{"corp", file, 3}, {"extra", file, 1}}, keywords: []string{"tags"}},
		},
		{
			name:   "resolved, a job the sources don't have",
			yaml:   "a:\n  script: x\n",
			merged: "ghost:\n  tags: [x]\n",
			job:    "ghost",
			want:   want{tags: []Keyword{{"x", file, 0}}, keywords: []string{"tags"}},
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
			i := slices.IndexFunc(c.Jobs, func(j Job) bool { return j.Name == tt.job })
			require.GreaterOrEqual(t, i, 0)
			j := c.Jobs[i]
			assert.Equal(t, tt.want, want{project: j.Plumber.Project, tags: j.Tags, unread: j.Plumber.UnresolvedTags, keywords: j.Plumber.Keywords, reports: j.Plumber.Reports, matrix: j.Plumber.Matrix})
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

func each(name string, n int) []map[string]string {
	out := make([]map[string]string, n)
	for i := range out {
		out[i] = map[string]string{name: strconv.Itoa(i)}
	}
	return out
}
