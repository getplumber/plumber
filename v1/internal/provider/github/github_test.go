package github

import (
	"errors"
	"io/fs"
	"path"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/provider/github/model"
	"github.com/getplumber/plumber/v1/internal/provider/yamldoc"
)

// files is a commit's files, by path.
type files map[string]string

func (f files) ReadFile(name string) ([]byte, error) {
	s, ok := f[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}

func (f files) ReadDir(dir, pattern string) ([]string, error) {
	if pattern == "[" {
		return nil, errors.New("bad pattern")
	}
	var out []string
	for p := range f {
		if path.Dir(p) == dir {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out, nil
}

// failing fails ReadDir when list is nil, and every ReadFile.
type failing struct{ list []string }

func (failing) ReadFile(string) ([]byte, error) { return nil, errors.New("read") }

func (f failing) ReadDir(string, string) ([]string, error) {
	if f.list == nil {
		return nil, errors.New("list")
	}
	return f.list, nil
}

func TestInputProblems(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []string
	}
	tests := []struct {
		name      string
		workflows []*model.Workflow
		invalid   []string
		want      want
	}{
		{name: "no workflow"},
		{name: "no problem", workflows: []*model.Workflow{{Path: "a.yml"}}},
		{
			name: "each problem with the path of its workflow",
			workflows: []*model.Workflow{
				{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}, {Line: 5, Message: "y"}}},
				{Path: "b.yml"},
				{Path: "c.yml", Problems: []yamldoc.Problem{{Line: 1, Message: "z"}}},
			},
			want: want{problems: []string{"a.yml: line 2: x", "a.yml: line 5: y", "c.yml: line 1: z"}},
		},
		{
			name:      "invalid files after the problems",
			workflows: []*model.Workflow{{Path: "a.yml", Problems: []yamldoc.Problem{{Line: 2, Message: "x"}}}},
			invalid:   []string{"parse b.yml: yaml: line 1: bad"},
			want:      want{problems: []string{"a.yml: line 2: x", "parse b.yml: yaml: line 1: bad"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in := &Github{Workflows: tt.workflows, invalid: tt.invalid}
			assert.Equal(t, tt.want.problems, in.Problems())
		})
	}
}

func TestLoad(t *testing.T) {
	t.Parallel()
	type want struct {
		workflows []string // paths of the workflows; never nil
		invalid   []string // the parse errors of the files left out
		error     assert.ErrorAssertionFunc
	}
	tests := []struct {
		name  string
		files Files
		want  want
	}{
		{
			name: ".yml and .yaml files of .github/workflows, sorted",
			files: files{
				".github/workflows/release.yaml": "jobs:\n  a: 1\n",
				".github/workflows/ci.yml":       "jobs:\n  build:\n    container: node:22\n",
				".github/workflows/README.md":    "x",
				".github/workflows/sub/x.yml":    "jobs: {}\n",
				".github/dependabot.yml":         "version: 2\n",
			},
			want: want{workflows: []string{".github/workflows/ci.yml", ".github/workflows/release.yaml"}, error: assert.NoError},
		},
		{name: "no workflow is an empty list", files: files{}, want: want{workflows: []string{}, error: assert.NoError}},
		{
			name: "invalid YAML left out, the other workflows kept",
			files: files{
				".github/workflows/broken.yml": "jobs: [\n",
				".github/workflows/ci.yml":     "jobs:\n  build:\n    container: node:22\n",
			},
			want: want{
				workflows: []string{".github/workflows/ci.yml"},
				invalid:   []string{"parse .github/workflows/broken.yml: yaml: line 1: did not find expected node content"},
				error:     assert.NoError,
			},
		},
		{name: "failing ReadDir", files: failing{}, want: want{error: errorContains("list")}},
		{name: "failing ReadFile", files: failing{list: []string{".github/workflows/ci.yml"}}, want: want{error: errorContains("read")}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			in, err := Load(tt.files)
			tt.want.error(t, err)
			if err != nil {
				return
			}
			assert.NotNil(t, in.Workflows, "Workflows is nil, want a list: the policy input has no null")
			got := []string{}
			for _, w := range in.Workflows {
				got = append(got, w.Path)
			}
			assert.Equal(t, tt.want.workflows, got)
			assert.Equal(t, tt.want.invalid, in.invalid)
		})
	}
}

func TestProvider(t *testing.T) {
	t.Parallel()
	type want struct {
		provider string
	}
	tests := []struct {
		name string
		doc  *Github
		want want
	}{
		{name: "github", doc: &Github{}, want: want{provider: "github"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.provider, tt.doc.Provider())
		})
	}
}
