package model

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolve(t *testing.T) {
	t.Parallel()
	type want struct {
		dflt     *Image
		files    []string
		vars     map[string]Variable
		jobs     []Job
		problems []string
		error    string
	}
	tests := []struct {
		name     string
		main     string
		includes []Source
		merged   string
		want     want
	}{
		{
			name: "values from the resolved pipeline, lines from the files",
			main: "include: c.yml\nown:\n  image: own:1\n",
			includes: []Source{func() Source {
				src := Decode("https://h/o/c/-/blob/s/c.yml", []byte("spec:\n  inputs:\n    tag:\n---\nscan:\n  image: s:$[[ inputs.tag ]]\n"))
				src.Origin = Origin{Kind: "component", Location: "h/o/c/scan@1"}
				return src
			}()},
			merged: "image: top:1\nscan:\n  image: s:2\nown:\n  image: own:1\ngone:\n  image: g:1\nbare: {}\n",
			want: want{
				dflt: &Image{Ref: "top:1"},
				jobs: []Job{
					{
						Name: "scan", File: "https://h/o/c/-/blob/s/c.yml", Line: 5, Image: &Image{Ref: "s:2", File: "https://h/o/c/-/blob/s/c.yml", Line: 6},
						InheritDefaultImage: true, Origin: "component", Include: "h/o/c/scan@1", InInclude: true,
					},
					{Name: "own", File: ".gitlab-ci.yml", Line: 2, Image: &Image{Ref: "own:1", File: ".gitlab-ci.yml", Line: 3}, InheritDefaultImage: true, Origin: Hardcoded},
					{Name: "gone", Image: &Image{Ref: "g:1"}, InheritDefaultImage: true},
					{Name: "bare", InheritDefaultImage: true},
				},
			},
		},
		{
			name:     "function lines from the files, when the files have the same steps",
			main:     "include: c.yml\nown:\n  run:\n    - func: r/g/a:1\nmoved:\n  run:\n    - func: r/g/old:1\n",
			includes: []Source{Decode("c.yml", []byte("scan:\n  run:\n    - func: r/g/s:1\n"))},
			merged:   "scan:\n  run:\n    - func: r/g/s:1\nown:\n  run:\n    - func: r/g/a:1\nmoved:\n  run:\n    - func: r/g/new:1\n    - func: r/g/more:1\n",
			want: want{jobs: []Job{
				{Name: "scan", File: "c.yml", Line: 1, InheritDefaultImage: true, InInclude: true, Functions: []Function{{Ref: "r/g/s:1", Kind: "remote", File: "c.yml", Line: 3}}},
				{Name: "own", File: ".gitlab-ci.yml", Line: 2, InheritDefaultImage: true, Origin: Hardcoded, Functions: []Function{{Ref: "r/g/a:1", Kind: "remote", File: ".gitlab-ci.yml", Line: 4}}},
				{Name: "moved", File: ".gitlab-ci.yml", Line: 5, InheritDefaultImage: true, Origin: Hardcoded, Functions: []Function{
					{Ref: "r/g/new:1", Kind: "remote", File: ".gitlab-ci.yml", Line: 5},
					{Ref: "r/g/more:1", Kind: "remote", File: ".gitlab-ci.yml", Line: 5},
				}},
			}},
		},
		{
			name: "variables, scripts and services from the files, the project's own files kept",
			main: "include: c.yml\nvariables:\n  G: g\nown:\n  variables:\n    A: a\n  script: [x]\n  services: [s:1]\n",
			includes: []Source{func() Source {
				src := Decode("c.yml", []byte("variables:\n  H: h\n"))
				src.Own = true
				return src
			}()},
			merged: "variables:\n  G: g\n  H: h\n  GONE: x\nown:\n  variables:\n    A: a\n    B: b\n  script: [x, more]\n  services: [s:1, new:1]\n",
			want: want{
				files: []string{".gitlab-ci.yml", "c.yml"},
				vars: map[string]Variable{
					"G":    {Value: "g", File: ".gitlab-ci.yml", Line: 3},
					"H":    {Value: "h", File: "c.yml", Line: 2},
					"GONE": {Value: "x", Unlocated: true},
				},
				jobs: []Job{{
					Name: "own", File: ".gitlab-ci.yml", Line: 4, InheritDefaultImage: true, Origin: Hardcoded,
					Variables: map[string]Variable{
						"A": {Value: "a", File: ".gitlab-ci.yml", Line: 6},
						"B": {Value: "b", File: ".gitlab-ci.yml", Line: 4, Unlocated: true},
					},
					Scripts:  []Script{{Text: "x", File: ".gitlab-ci.yml", Line: 7}, {Text: "more", File: ".gitlab-ci.yml", Line: 4}},
					Services: []Image{{Ref: "s:1", File: ".gitlab-ci.yml", Line: 8}, {Ref: "new:1", File: ".gitlab-ci.yml", Line: 4}},
				}},
			},
		},
		{
			name:   "allow_failure, when and rules lines from the files",
			main:   "own:\n  allow_failure: true\n  when: manual\n  rules:\n    - when: never\n",
			merged: "own:\n  allow_failure: true\n  when: on_success\n  rules:\n    - when: never\n    - when: manual\n",
			want: want{jobs: []Job{{
				Name: "own", File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Origin: Hardcoded,
				AllowFailure: &Keyword{Value: "true", File: ".gitlab-ci.yml", Line: 2},
				When:         &Keyword{Value: "on_success", File: ".gitlab-ci.yml", Line: 1},
				Rules: []Keyword{
					{Value: "never", File: ".gitlab-ci.yml", Line: 5},
					{Value: "manual", File: ".gitlab-ci.yml", Line: 1},
				},
			}}},
		},
		{
			name:   "rules the project redefines in a template",
			main:   ".base:\n  rules: [{when: never}]\nown:\n  extends: .base\n",
			merged: "own:\n  rules: [{when: never}]\n",
			want: want{jobs: []Job{{
				Name: "own", File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Origin: Hardcoded,
				Rules: []Keyword{{Value: "never", File: ".gitlab-ci.yml", Line: 2}}, OwnRules: true,
			}}},
		},
		{
			name:   "rules of a template no file has over the ones the project wrote",
			main:   ".base:\n  rules: [{when: never}]\nown:\n  extends: [.base, .gone]\n",
			merged: "own:\n  rules: [{if: $CI_COMMIT_TAG, when: never}]\n",
			want: want{jobs: []Job{{
				Name: "own", File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true,
				Rules: []Keyword{{Value: "never", File: ".gitlab-ci.yml", Line: 2}},
			}}},
		},
		{
			name:   "default image line from the file",
			main:   "default:\n  image: d:1\n",
			merged: "default:\n  image: d:1\n",
			want:   want{dflt: &Image{Ref: "d:1", File: ".gitlab-ci.yml", Line: 2}, jobs: []Job{}},
		},
		{
			name:     "problems of the files, not of the resolved pipeline",
			main:     "a: 1\n",
			includes: []Source{Decode("b.yml", []byte("- x\n"))},
			merged:   "c: 1\n",
			want:     want{jobs: []Job{}, problems: []string{"b.yml: line 1: a CI configuration is a mapping", ".gitlab-ci.yml: line 1: job a is a mapping"}},
		},
		{
			name:   "a list of the resolved pipeline that is too long",
			main:   "a: {}\n",
			merged: "a:\n  rules: [" + strings.Repeat("{when: never}, ", maxItems) + "]\n",
			want: want{
				jobs:     []Job{{Name: "a", File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Origin: Hardcoded, Rules: slices.Repeat([]Keyword{{Value: "never", File: ".gitlab-ci.yml", Line: 1}}, maxItems-1)}},
				problems: []string{".gitlab-ci.yml: the resolved pipeline: " + tooManyItems},
			},
		},
		{name: "invalid main file", main: "x: [\n", want: want{error: "parse .gitlab-ci.yml: yaml: line 1: did not find expected node content"}},
		{name: "invalid resolved pipeline", merged: "x: [\n", want: want{error: "the resolved pipeline: parse .gitlab-ci.yml: yaml: line 1: did not find expected node content"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := Resolve(Decode(".gitlab-ci.yml", []byte(tt.main)), tt.includes, []byte(tt.merged))
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.dflt, c.Default)
			if tt.want.files != nil {
				assert.Equal(t, tt.want.files, c.ProjectFiles)
				assert.Equal(t, tt.want.vars, c.Variables)
			}
			assert.Equal(t, tt.want.jobs, withoutKeywords(c.Jobs))
			var problems []string
			for _, p := range c.Problems {
				problems = append(problems, p.String())
			}
			assert.Equal(t, tt.want.problems, problems)
		})
	}
}
