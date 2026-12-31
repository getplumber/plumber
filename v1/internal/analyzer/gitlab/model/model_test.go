package model

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/getplumber/plumber/v1/internal/yamldoc"
)

func node(t *testing.T, src string) *yaml.Node {
	t.Helper()
	if src == "" {
		return nil
	}
	var doc yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &doc))
	return yamldoc.Resolve(doc.Content[0])
}

func parse(data []byte) (*Config, error) {
	return Build(Decode(".gitlab-ci.yml", data), nil)
}

func config(t *testing.T, src string) *Config {
	t.Helper()
	c, err := parse([]byte(src))
	require.NoError(t, err)
	c.Plumber.Problems, c.reported = nil, nil
	return c
}

func deepExtends() string {
	var b strings.Builder
	for i := range 12 {
		name, base := ".j"+string(rune('a'+i)), ".j"+string(rune('a'+i+1))
		b.WriteString(name + ":\n  id: " + name + "\n  extends: " + base + "\n")
	}
	b.WriteString(".jm:\n  id: .jm\n  image: deep:1\nbuild:\n  id: build\n  extends: .ja\n")
	return b.String()
}

func repeatedExtends() string {
	var b strings.Builder
	b.WriteString(".j0:\n  id: .j0\n")
	for i := range 8 {
		base := fmt.Sprintf(".j%d", i)
		fmt.Fprintf(&b, ".j%d:\n  id: .j%d\n  extends: [%s]\n", i+1, i+1, strings.Join(slices.Repeat([]string{base}, 9), ", "))
	}
	b.WriteString("build:\n  id: build\n  extends: .j8\n")
	return b.String()
}

func job(name string, line int, img *Image) Job {
	return Job{Name: name, Plumber: JobFacts{File: ".gitlab-ci.yml", Line: line, InheritDefaultImage: true}, Image: img}
}

func withoutKeywords(jobs []Job) []Job {
	out := slices.Clone(jobs)
	for i := range out {
		out[i].Plumber.Keywords, out[i].Only, out[i].Rules = nil, nil, nil
	}
	return out
}

func TestParse(t *testing.T) {
	t.Parallel()
	type want struct {
		dflt     *Image
		jobs     []Job
		problems []Problem
		error    assert.ErrorAssertionFunc
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "empty", yaml: "", want: want{jobs: []Job{}, error: assert.NoError}},
		{name: "invalid YAML", yaml: "build: [\n", want: want{error: assert.Error}},
		{name: "invalid second document", yaml: "a: 1\n---\nb: [\n", want: want{error: assert.Error}},
		{
			name: "reference in a loop",
			yaml: ".a:\n  image: !reference [.a, image]\nbuild:\n  extends: .a\n",
			want: want{
				jobs:  []Job{{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Unresolved: true}}},
				error: assert.NoError,
			},
		},
		{
			name: "extends deeper than GitLab follows",
			yaml: deepExtends(),
			want: want{
				jobs:  []Job{{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 40, InheritDefaultImage: true, Unresolved: true, UnresolvedTags: true}}},
				error: assert.NoError,
			},
		},
		{
			name: "job image string",
			yaml: "---\nbuild:\n  image: node:latest\n  script:\n  - node --version\n",
			want: want{
				jobs:  []Job{job("build", 2, &Image{Name: "node:latest", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 3}})},
				error: assert.NoError,
			},
		},
		{
			name: "image object, hidden job and keywords",
			yaml: "stages: [build]\nvariables: {A: b}\n.tmpl:\n  image: x\nbuild:\n  image:\n    name: node:22\n    entrypoint: ['']\ntest:\n  script: [echo]\n",
			want: want{
				jobs:  []Job{job("build", 5, &Image{Name: "node:22", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 7}}), job("test", 9, nil)},
				error: assert.NoError,
			},
		},
		{
			name: "default image",
			yaml: "default:\n  image: ruby:3\nimage: old:1\nbuild:\n  script: [x]\n",
			want: want{
				dflt:  &Image{Name: "ruby:3", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}},
				jobs:  []Job{job("build", 4, nil)},
				error: assert.NoError,
			},
		},
		{
			name: "top-level image",
			yaml: "image: old:1\nbuild:\n  script: [x]\n",
			want: want{
				dflt:  &Image{Name: "old:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 1}},
				jobs:  []Job{job("build", 2, nil)},
				error: assert.NoError,
			},
		},
		{
			name: "spec header",
			yaml: "spec:\n  inputs: {}\n---\nbuild:\n  image: node:20\n",
			want: want{
				jobs:  []Job{job("build", 4, &Image{Name: "node:20", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 5}})},
				error: assert.NoError,
			},
		},
		{
			name: "image object without name",
			yaml: "build:\n  image:\n    entrypoint: ['']\n",
			want: want{
				jobs:  []Job{job("build", 1, nil)},
				error: assert.NoError,
			},
		},
		{
			name: "null image",
			yaml: "default:\n  image: ~\nbuild:\n  image: null\n",
			want: want{
				jobs:  []Job{job("build", 3, nil)},
				error: assert.NoError,
			},
		},
		{
			name: "jobs a top-level merge key brings",
			yaml: ".t: &t\n  k:\n    image: b:latest\n    script: x\n<<: *t\nown:\n  image: c:1\n",
			want: want{
				jobs:  []Job{job("own", 6, &Image{Name: "c:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 7}}), job("k", 2, &Image{Name: "b:latest", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 3}})},
				error: assert.NoError,
			},
		},
		{
			name: "merge key",
			yaml: ".base: &base\n  image: node:latest\nbuild:\n  <<: *base\n  script: [x]\n",
			want: want{
				jobs:  []Job{job("build", 3, &Image{Name: "node:latest", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}})},
				error: assert.NoError,
			},
		},
		{
			name: "extends",
			yaml: ".a:\n  image: a:1\n.b:\n  extends: .a\n  image: b:1\nfrom-a:\n  extends: .a\nfrom-b:\n  extends: [.b]\nlast-wins:\n  extends: [.b, .a]\nown-wins:\n  extends: .b\n  image: own:1\n",
			want: want{
				jobs: []Job{
					job("from-a", 6, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}),
					job("from-b", 8, &Image{Name: "b:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 5}}),
					job("last-wins", 10, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}),
					job("own-wins", 12, &Image{Name: "own:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 14}}),
				},
				error: assert.NoError,
			},
		},
		{
			name: "extends merges the image mapping",
			yaml: ".a:\n  image: a:1\nbuild:\n  extends: .a\n  image:\n    entrypoint: ['']\n",
			want: want{
				jobs:  []Job{job("build", 3, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}})},
				error: assert.NoError,
			},
		},
		{
			name: "extends a job the file doesn't have, or in a loop",
			yaml: "build:\n  extends: .included\nloop:\n  extends: loop\nlist:\n  extends: [.a, 1, [x]]\n.a:\n  image: a:1\n",
			want: want{
				jobs: []Job{
					{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Unresolved: true, UnresolvedTags: true}},
					{Name: "loop", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Unresolved: true, UnresolvedTags: true}},
					{Name: "list", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 5, InheritDefaultImage: true, Unresolved: true, UnresolvedTags: true}, Image: &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 8}}},
				},
				error: assert.NoError,
			},
		},
		{
			name: "trigger and inherit",
			yaml: `.t:
  trigger: other/project
deploy:
  extends: .t
no-default:
  inherit:
    default: false
some-defaults:
  inherit:
    default: [retry, tags]
with-image:
  inherit:
    default: [image]
variables-only:
  inherit:
    variables: false
all:
  inherit:
    default: true
`,
			want: want{
				jobs: []Job{
					{Name: "deploy", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Trigger: true}},
					{Name: "no-default", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 5}},
					{Name: "some-defaults", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 8}},
					job("with-image", 11, nil),
					{Name: "variables-only", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 14, InheritDefaultImage: true, GlobalVariables: Inheritance{Partial: true}}},
					job("all", 17, nil),
				},
				error: assert.NoError,
			},
		},
		{
			name: "reference",
			yaml: ".a:\n  image: a:1\n.b:\n  image: !reference [.a, image]\nbuild:\n  image: !reference [.b, image]\nname:\n  image:\n    name: !reference [.a, image]\nmissing:\n  image: !reference [.included, image]\n",
			want: want{
				jobs: []Job{
					job("build", 5, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}),
					job("name", 7, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}),
					{Name: "missing", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 10, InheritDefaultImage: true, Unresolved: true}},
				},
				error: assert.NoError,
			},
		},
		{
			name: "wrong shapes",
			yaml: "build: [x]\n.t:\n  image: [y]\ntest:\n  extends: .t\nlint:\n  extends: .t\n",
			want: want{
				jobs:     []Job{job("test", 4, nil), job("lint", 6, nil)},
				problems: []Problem{{File: ".gitlab-ci.yml", Line: 1, Message: "job build is a mapping"}, {File: ".gitlab-ci.yml", Line: 3, Message: "an image is a string"}},
				error:    assert.NoError,
			},
		},
		{
			name: "root not a mapping",
			yaml: "- a\n",
			want: want{
				jobs:     []Job{},
				problems: []Problem{{File: ".gitlab-ci.yml", Line: 1, Message: "a CI configuration is a mapping"}},
				error:    assert.NoError,
			},
		},
		{
			name: "a job name GitLab refuses",
			yaml: strings.Repeat("é", 256) + ": {script: [x]}\n" + strings.Repeat("é", 255) + ": {script: x}\n",
			want: want{
				jobs:     []Job{{Name: strings.Repeat("é", 255), Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 2, InheritDefaultImage: true}}},
				problems: []Problem{{File: ".gitlab-ci.yml", Line: 1, Message: "a job name has more than 255 characters"}},
				error:    assert.NoError,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			if !tt.want.error(t, err) || err != nil {
				return
			}
			for i := range c.Jobs {
				c.Jobs[i].Plumber.Scripts, c.Jobs[i].Plumber.Origin = nil, ""
			}
			assert.Equal(t, tt.want.dflt, c.Plumber.DefaultImage)
			assert.Equal(t, tt.want.jobs, withoutKeywords(c.Jobs))
			assert.Equal(t, tt.want.problems, c.Plumber.Problems)
		})
	}
}

func TestRoot(t *testing.T) {
	t.Parallel()
	type want struct {
		doc   string
		ok    bool
		spec  bool
		error assert.ErrorAssertionFunc
		loops int
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "empty file", want: want{error: assert.NoError}},
		{name: "one document", yaml: "doc: one\n", want: want{doc: "one", ok: true, error: assert.NoError}},
		{name: "spec header, then the configuration", yaml: "spec: {}\ndoc: one\n---\ndoc: two\n", want: want{doc: "two", ok: true, spec: true, error: assert.NoError}},
		{name: "two documents, no spec in the first", yaml: "doc: one\n---\ndoc: two\n", want: want{doc: "one", ok: true, error: assert.NoError}},
		{name: "spec alone is the configuration", yaml: "spec: {}\ndoc: one\n", want: want{doc: "one", ok: true, error: assert.NoError}},
		{name: "third document not read", yaml: "spec: {}\n---\ndoc: two\n---\ndoc: [\n", want: want{doc: "two", ok: true, spec: true, error: assert.NoError}},
		{name: "an alias in its own value, in each document", yaml: "spec: &s [*s]\n---\ndoc: two\nx: &x [*x]\n", want: want{doc: "two", ok: true, spec: true, loops: 2, error: assert.NoError}},
		{name: "too many aliases", yaml: "x: &x [" + strings.Repeat("a, ", 200000) + "]\ndoc: *x\n", want: want{error: assert.Error}},
		{name: "invalid YAML", yaml: "doc: [\n", want: want{error: assert.Error}},
		{name: "invalid second document", yaml: "doc: one\n---\ndoc: [\n", want: want{error: assert.Error}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			src := root([]byte(tt.yaml))
			ok := src.root != nil
			if !tt.want.error(t, src.err) || !assert.Equal(t, tt.want.ok, ok) || !ok {
				return
			}
			assert.Equal(t, tt.want.spec, src.spec != nil)
			assert.Len(t, src.loops, tt.want.loops)
			doc := yamldoc.Value(src.root, "doc")
			require.NotNil(t, doc, "root() returned no document with the key doc")
			assert.Equal(t, tt.want.doc, doc.Value)
		})
	}
}

func TestConfigJob(t *testing.T) {
	t.Parallel()
	type want struct {
		job Job
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no image", yaml: "build:\n  stage: test\n", want: want{job: job("build", 1, nil)}},
		{
			name: "variables of the jobs it extends, its own win",
			yaml: ".a:\n  variables:\n    A: a\n    B: base\nbuild:\n  extends: .a\n  variables:\n    B: own\n",
			want: want{job: Job{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 5, InheritDefaultImage: true}, Variables: map[string]Variable{
				"A": {Value: "a", Plumber: VariableFacts{File: ".gitlab-ci.yml", Line: 3}},
				"B": {Value: "own", Plumber: VariableFacts{File: ".gitlab-ci.yml", Line: 8}},
			}}},
		},
		{
			name: "scripts and services, from the default it inherits",
			yaml: "default:\n  before_script: [b]\n  services: [docker:dind]\nbuild:\n  script: s\n",
			want: want{job: Job{
				Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 4, InheritDefaultImage: true, Scripts: []Script{
					{Text: "b", File: ".gitlab-ci.yml", Line: 2},
					{Text: "s", File: ".gitlab-ci.yml", Line: 5},
				}},
				Services: []Image{{Name: "docker:dind", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 3}}},
			}},
		},
		{name: "own image", yaml: "build:\n  image: node:22\n", want: want{job: job("build", 1, &Image{Name: "node:22", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}})}},
		{
			name: "image of the job it extends",
			yaml: ".a:\n  image: a:1\nbuild:\n  extends: .a\n",
			want: want{job: job("build", 3, &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}})},
		},
		{
			name: "own image wins",
			yaml: ".a:\n  image: a:1\nbuild:\n  extends: .a\n  image: own:1\n",
			want: want{job: job("build", 3, &Image{Name: "own:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 5}})},
		},
		{
			name: "trigger of the job it extends",
			yaml: ".t:\n  trigger: other/project\nbuild:\n  extends: .t\n",
			want: want{job: Job{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Trigger: true}}},
		},
		{name: "inherits no default", yaml: "build:\n  inherit:\n    default: false\n", want: want{job: Job{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1}}}},
		{
			name: "own inherit wins over the one it extends",
			yaml: ".a:\n  inherit:\n    default: false\nbuild:\n  extends: .a\n  inherit:\n    default: true\n",
			want: want{job: job("build", 4, nil)},
		},
		{
			name: "extends a job the file doesn't have",
			yaml: "build:\n  extends: .included\n",
			want: want{job: Job{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Unresolved: true, UnresolvedTags: true}}},
		},
		{
			name: "image that references a job the file doesn't have",
			yaml: "build:\n  image: !reference [.included, image]\n",
			want: want{job: Job{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Unresolved: true}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			var key *yaml.Node
			yamldoc.Pairs(c.root, func(k, _ *yaml.Node) {
				if k.Value == "build" {
					key = k
				}
			})
			got := c.job(key)
			got.Plumber.Origin, got.Plumber.Keywords = "", nil
			assert.Equal(t, tt.want.job, got)
		})
	}
}

func TestConfigKeyword(t *testing.T) {
	t.Parallel()
	type want struct {
		value string
	}
	tests := []struct {
		name    string
		yaml    string
		inherit string
		want    want
	}{
		{name: "none", yaml: "build:\n  stage: test\n"},
		{name: "its own", yaml: "default:\n  services: [d]\nbuild:\n  services: [own]\n", want: want{value: "own"}},
		{name: "of the job it extends", yaml: ".a:\n  services: [a]\nbuild:\n  extends: .a\n", want: want{value: "a"}},
		{name: "of the default", yaml: "default:\n  services: [d]\nbuild: {}\n", want: want{value: "d"}},
		{name: "the top-level keyword", yaml: "services: [top]\nbuild: {}\n", want: want{value: "top"}},
		{name: "no default inherited", yaml: "default:\n  services: [d]\nbuild: {}\n", inherit: "default: false\n"},
		{name: "a default list without it", yaml: "default:\n  services: [d]\nbuild: {}\n", inherit: "default: [image]\n"},
		{name: "a default list with it", yaml: "default:\n  services: [d]\nbuild: {}\n", inherit: "default: [services]\n", want: want{value: "d"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			chain, _ := c.chain("build")
			var got string
			if r := c.keyword(chain, node(t, tt.inherit), "services"); r.node != nil {
				got = r.node.Content[0].Value
			}
			assert.Equal(t, tt.want.value, got)
		})
	}
}

func nested(leaf string) string {
	const levels, width = 5, 9
	var b strings.Builder
	b.WriteString(".l0: [" + leaf + "]\n")
	for i := range levels {
		fmt.Fprintf(&b, ".l%d: [%s]\n", i+1, strings.Join(slices.Repeat([]string{fmt.Sprintf("!reference [.l%d]", i)}, width), ", "))
	}
	return b.String()
}

func TestConfigItems(t *testing.T) {
	t.Parallel()
	type want struct {
		items  int
		whole  bool
		unread *Problem
	}
	tooMany := func(line int) *Problem {
		return &Problem{File: ".gitlab-ci.yml", Line: line, Message: tooManyValues}
	}
	tests := []struct {
		name string
		yaml string
		read yamldoc.Copies
		want want
	}{
		{name: "none", yaml: "y: 1\n", want: want{whole: true}},
		{name: "a scalar", yaml: "x: a\n", want: want{items: 1, whole: true}},
		{name: "a list in a list", yaml: "x: [a, [b, c]]\n", want: want{items: 3, whole: true}},
		{name: "a reference that doesn't resolve", yaml: "x: [a, !reference [.y], b]\n", want: want{items: 2}},
		{name: "at the limit, the list itself counted", yaml: "x: [a, b]\n", read: yamldoc.Copies{Values: maxJobValues - 3}, want: want{items: 2, whole: true}},
		{name: "one value over the limit", yaml: "x:\n  - a\n  - b\n", read: yamldoc.Copies{Values: maxJobValues - 2}, want: want{items: 1, unread: tooMany(3)}},
		{name: "the text over the limit", yaml: "x: [ab]\n", read: yamldoc.Copies{Text: maxJobText - 1}, want: want{unread: tooMany(1)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			c.read = tt.read
			var got want
			got.whole = c.items(c.top("x"), func(ref) { got.items++ })
			got.unread = c.Plumber.Unread
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestBuildUnread(t *testing.T) {
	t.Parallel()
	jobs := func(base string) string {
		var b strings.Builder
		b.WriteString(".base:\n" + base)
		for i := range 60 {
			fmt.Fprintf(&b, "j%d: {extends: .base}\n", i)
		}
		return b.String()
	}
	lines := func(format string) string {
		var b strings.Builder
		for i := range 9000 {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	wide := func(keys int) string {
		var b strings.Builder
		b.WriteString(".w:\n")
		for i := range keys {
			fmt.Fprintf(&b, "  k%d: x\n", i)
		}
		return b.String()
	}
	type want struct {
		message string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "nested references", yaml: nested("a") + "a: {script: !reference [.l5]}\n", want: want{message: tooManyItems}},
		{name: "nested references of empty lists", yaml: nested("") + "a: {script: !reference [.l5]}\n", want: want{message: tooManyItems}},
		{name: "a script that jobs extend", yaml: jobs("  script:\n" + lines("    - echo %d\n")), want: want{message: tooManyValues}},
		{name: "variables that jobs extend", yaml: jobs("  variables:\n" + lines("    V%d: x\n")), want: want{message: tooManyValues}},
		{name: "keys that jobs extend", yaml: jobs(lines("  k%d: x\n")), want: want{message: tooManyValues}},
		{name: "reports that jobs extend", yaml: jobs("  artifacts:\n    reports:\n" + lines("      r%d: x\n")), want: want{message: tooManyValues}},
		{name: "functions that jobs extend", yaml: jobs("  run:\n" + lines("    - {name: n%d, func: f}\n")), want: want{message: tooManyValues}},
		{name: "a text that jobs extend", yaml: jobs("  image: " + strings.Repeat("a", maxJobText/50) + "\n"), want: want{message: tooManyValues}},
		{name: "a long list", yaml: "a: {script: [" + strings.Repeat("a, ", maxItems) + "]}\n", want: want{message: tooManyItems}},
		{name: "bases that jobs extend", yaml: jobs("  extends: [" + strings.Repeat("x, ", 9000) + "]\n"), want: want{message: tooManyValues}},
		{name: "a text behind a reference", yaml: ".t: {s: " + strings.Repeat("a", maxJobText/50) + "}\na: {script: [" + strings.Repeat("!reference [.t, s], ", 60) + "]}\n", want: want{message: tooManyValues}},
		{name: "a cache key that jobs extend", yaml: jobs("  cache: {key: " + strings.Repeat("a", maxJobText/50) + ", paths: [a]}\n"), want: want{message: tooManyValues}},
		{name: "a function that jobs extend", yaml: jobs("  run: [{name: n, func: {x: " + strings.Repeat("a", maxJobText/50) + "}}]\n"), want: want{message: tooManyValues}},
		{name: "a matrix of many variables", yaml: "a:\n  parallel:\n    matrix:\n      - A: [" + strings.Repeat("a, ", 100) + "]\n" + strings.ReplaceAll(lines("    V%d: x\n"), "    V", "        V"), want: want{message: tooManyValues}},
		{name: "a function reference that isn't found", yaml: jobs("  run: [!reference [" + strings.Repeat("a", maxJobText/50) + "]]\n"), want: want{message: tooManyValues}},
		{name: "a long function behind a short name", yaml: jobs("  run: [{func: {git: {url: a/b, rev: x, extra: [" + strings.Repeat("a, ", 9000) + "]}}}]\n"), want: want{message: tooManyValues}},
		{name: "references into a wide mapping", yaml: wide(9000) + jobs("  script: ["+strings.Repeat("!reference [.w, k1], ", 100)+"]\n")},
		{name: "many jobs that share many scripts", yaml: wide(300) + jobs("  script: ["+strings.Repeat("!reference [.w, k1], ", 20)+"]\n")},
		{name: "tags in each job of a matrix", yaml: jobs("  tags: [$A, " + strings.Repeat("a", maxJobText/1000) + "]\n  parallel: {matrix: [{A: [" + strings.Repeat("a, ", 199) + "]}]}\n"), want: want{message: tooManyValues}},
		{name: "a long value in each job of a matrix", yaml: "a: {parallel: {matrix: [{A: [" + strings.Repeat("a", maxJobText/50) + "], B: [" + strings.Repeat("b, ", 199) + "]}]}}\n", want: want{message: tooManyValues}},
		{name: "aliases of the file", yaml: ".x: &x [" + strings.Repeat("a, ", 200000) + "]\na: {script: *x}\n", want: want{message: "line 2: " + yamldoc.ErrTooManyCopies.Error()}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := parse([]byte(tt.yaml))
			require.NoError(t, err)
			var message string
			if c.Plumber.Unread != nil {
				message = c.Plumber.Unread.Message
			}
			assert.Equal(t, tt.want.message, message)
		})
	}
}

func TestConfigServices(t *testing.T) {
	t.Parallel()
	type want struct {
		services []Image
		problems []string
	}
	at := func(ref string, line int) Image {
		return Image{Name: ref, Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: line}}
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "none", yaml: "build: {}\n"},
		{
			name: "strings, names and references",
			yaml: ".dind:\n  services: [docker:dind]\nbuild:\n  services:\n    - redis:7\n    - name: postgres:16\n      alias: db\n    - !reference [.dind, services]\n",
			want: want{services: []Image{at("redis:7", 5), at("postgres:16", 6), at("docker:dind", 2)}},
		},
		{
			name: "a service that isn't a string is a problem",
			yaml: "build:\n  services:\n    - name: [x]\n",
			want: want{problems: []string{".gitlab-ci.yml: line 3: an image is a string"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			chain, _ := c.chain("build")
			assert.Equal(t, tt.want.services, c.services(c.keyword(chain, nil, "services")))
			var problems []string
			for _, p := range c.Plumber.Problems {
				problems = append(problems, p.String())
			}
			assert.Equal(t, tt.want.problems, problems)
		})
	}
}

func TestConfigChain(t *testing.T) {
	t.Parallel()
	type want struct {
		ids []string
		gap int
	}
	tests := []struct {
		name string
		yaml string
		job  string
		want want
	}{
		{name: "no extends", yaml: "build:\n  id: build\n", job: "build", want: want{ids: []string{"build"}, gap: -1}},
		{
			name: "one base",
			yaml: ".a:\n  id: .a\nbuild:\n  id: build\n  extends: .a\n",
			job:  "build",
			want: want{ids: []string{"build", ".a"}, gap: -1},
		},
		{
			name: "the last base of a list comes first, each with its own bases",
			yaml: ".a:\n  id: .a\n.b:\n  id: .b\n  extends: .c\n.c:\n  id: .c\nbuild:\n  id: build\n  extends: [.a, .b]\n",
			job:  "build",
			want: want{ids: []string{"build", ".b", ".c", ".a"}, gap: -1},
		},
		{name: "base the file doesn't have", yaml: "build:\n  id: build\n  extends: .included\n", job: "build", want: want{ids: []string{"build"}, gap: 1}},
		{
			name: "the base the file doesn't have is between two others",
			yaml: ".a:\n  id: .a\n.b:\n  id: .b\nbuild:\n  id: build\n  extends: [.a, .x, .b]\n",
			job:  "build",
			want: want{ids: []string{"build", ".b", ".a"}, gap: 2},
		},
		{name: "extends itself", yaml: "loop:\n  id: loop\n  extends: loop\n", job: "loop", want: want{ids: []string{"loop"}, gap: 1}},
		{name: "extends a reference that doesn't resolve", yaml: "build:\n  id: build\n  extends: !reference [.x, extends]\n", job: "build", want: want{ids: []string{"build"}, gap: 1}},
		{
			name: "a base two others extend is read once, where it comes first",
			yaml: ".a:\n  id: .a\n  extends: .c\n.b:\n  id: .b\n  extends: .c\n.c:\n  id: .c\nbuild:\n  id: build\n  extends: [.a, .b]\n",
			job:  "build",
			want: want{ids: []string{"build", ".b", ".c", ".a"}, gap: -1},
		},
		{
			name: "a base repeated at each level",
			yaml: repeatedExtends(),
			job:  "build",
			want: want{ids: []string{"build", ".j8", ".j7", ".j6", ".j5", ".j4", ".j3", ".j2", ".j1", ".j0"}, gap: -1},
		},
		{name: "job the file doesn't have", yaml: "build:\n  id: build\n", job: "nope"},
		{name: "job that is no mapping", yaml: "build: [x]\n", job: "build"},
		{
			name: "deeper than maxExtends",
			yaml: deepExtends(),
			job:  "build",
			want: want{ids: []string{"build", ".ja", ".jb", ".jc", ".jd", ".je", ".jf", ".jg", ".jh", ".ji", ".jj", ".jk"}, gap: 12},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			refs, gap := config(t, tt.yaml).chain(tt.job)
			var got []string
			for _, r := range refs {
				got = append(got, yamldoc.Value(r.node, "id").Value)
			}
			assert.Equal(t, tt.want, want{ids: got, gap: gap})
		})
	}
}

func TestExtends(t *testing.T) {
	t.Parallel()
	type want struct {
		names []string
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no extends"},
		{name: "string", yaml: ".a\n", want: want{names: []string{".a"}}},
		{name: "list", yaml: "[.a, .b]\n", want: want{names: []string{".a", ".b"}}},
		{name: "list items that are no string are dropped", yaml: "[.a, 1, [x], {y: z}]\n", want: want{names: []string{".a", "1"}}},
		{name: "empty list", yaml: "[]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.names, extends(node(t, tt.yaml)))
		})
	}
}

func TestConfigInheritsDefault(t *testing.T) {
	t.Parallel()
	type want struct {
		inherits bool
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "default: false", yaml: "default: false\n"},
		{name: "default: true", yaml: "default: true\n", want: want{inherits: true}},
		{name: "default: False, YAML 1.1 false", yaml: "default: False\n", want: want{inherits: false}},
		{name: "default: FALSE, YAML 1.1 false", yaml: "default: FALSE\n", want: want{inherits: false}},
		{name: "default: no, YAML 1.1 false", yaml: "default: no\n", want: want{inherits: false}},
		{name: "default: No, YAML 1.1 false", yaml: "default: No\n", want: want{inherits: false}},
		{name: "default: NO, YAML 1.1 false", yaml: "default: NO\n", want: want{inherits: false}},
		{name: "default: off, YAML 1.1 false", yaml: "default: off\n", want: want{inherits: false}},
		{name: "default: Off, YAML 1.1 false", yaml: "default: Off\n", want: want{inherits: false}},
		{name: "default: OFF, YAML 1.1 false", yaml: "default: OFF\n", want: want{inherits: false}},
		{name: "default: yes", yaml: "default: yes\n", want: want{inherits: true}},
		{name: "quoted false is a string, not a boolean", yaml: "default: 'false'\n", want: want{inherits: true}},
		{name: "list without image", yaml: "default: [retry, tags]\n"},
		{name: "list with image", yaml: "default: [retry, image]\n", want: want{inherits: true}},
		{name: "empty list", yaml: "default: []\n"},
		{name: "no default key", yaml: "variables: false\n", want: want{inherits: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := merge(Source{}, nil)
			require.NoError(t, err)
			assert.Equal(t, tt.want.inherits, c.inheritsDefault(node(t, tt.yaml), "image"))
		})
	}
}

func TestInheritanceIncludes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name        string
		inheritance Inheritance
		want        bool
	}{
		{name: "everything", want: true},
		{name: "a list with the name", inheritance: Inheritance{Partial: true, Names: map[string]bool{"A": true}}, want: true},
		{name: "a list without it", inheritance: Inheritance{Partial: true, Names: map[string]bool{"B": true}}},
		{name: "nothing", inheritance: Inheritance{Partial: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.inheritance.Includes("A"))
		})
	}
}

func TestConfigInheritedNames(t *testing.T) {
	t.Parallel()
	list := node(t, "[image, tags]")
	c := &Config{inherited: map[*yaml.Node]map[string]bool{}}
	assert.Equal(t, map[string]bool{"image": true, "tags": true}, c.inheritedNames(list))
	list.Content = nil
	assert.Equal(t, map[string]bool{"image": true, "tags": true}, c.inheritedNames(list), "the list is read once")
}

func TestConfigMapping(t *testing.T) {
	t.Parallel()
	shared := node(t, "{a: x, b: null, <<: {a: y, c: z}}")
	c := &Config{mappings: map[*yaml.Node]map[string]*yaml.Node{}}
	values := map[string]string{}
	for name, v := range c.mapping(shared) {
		values[name] = v.Value
	}
	assert.Equal(t, map[string]string{"a": "x", "c": "z"}, values)
	shared.Content = nil
	assert.Len(t, c.mapping(shared), 2, "the mapping is read once")
}

func TestConfigImage(t *testing.T) {
	t.Parallel()
	type want struct {
		image    *Image
		resolved bool
		problems []Problem
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no image", yaml: ".j:\n  script: [x]\n", want: want{resolved: true}},
		{name: "string", yaml: ".j:\n  image: node:22\n", want: want{image: &Image{Name: "node:22", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}, resolved: true}},
		{
			name: "mapping with a name",
			yaml: ".j:\n  image:\n    name: node:22\n    entrypoint: ['']\n",
			want: want{image: &Image{Name: "node:22", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 3}}, resolved: true},
		},
		{name: "mapping without a name", yaml: ".j:\n  image:\n    entrypoint: ['']\n", want: want{resolved: true}},
		{
			name: "sequence",
			yaml: ".j:\n  image: [y]\n",
			want: want{resolved: true, problems: []Problem{{File: ".gitlab-ci.yml", Line: 2, Message: "an image is a string"}}},
		},
		{
			name: "reference",
			yaml: ".a:\n  image: a:1\n.j:\n  image: !reference [.a, image]\n",
			want: want{image: &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}, resolved: true},
		},
		{
			name: "name that is a reference",
			yaml: ".a:\n  image: a:1\n.j:\n  image:\n    name: !reference [.a, image]\n",
			want: want{image: &Image{Name: "a:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 2}}, resolved: true},
		},
		{name: "reference to a job the file doesn't have", yaml: ".j:\n  image: !reference [.included, image]\n"},
		{name: "name that references a job the file doesn't have", yaml: ".j:\n  image:\n    name: !reference [.included, image]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			got, resolved := c.image(c.value(c.top(".j"), "image"))
			assert.Equal(t, tt.want.image, got)
			assert.Equal(t, tt.want.resolved, resolved)
			assert.Equal(t, tt.want.problems, c.Plumber.Problems)
		})
	}
}

func TestConfigResolve(t *testing.T) {
	t.Parallel()
	type want struct {
		value    string
		resolved bool
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no node", yaml: ".a: 1\n", want: want{resolved: true}},
		{name: "not a reference", yaml: ".in: plain\n", want: want{value: "plain", resolved: true}},
		{name: "reference", yaml: ".a:\n  image: a:1\n.in: !reference [.a, image]\n", want: want{value: "a:1", resolved: true}},
		{
			name: "reference to a reference",
			yaml: ".a:\n  image: a:1\n.b:\n  image: !reference [.a, image]\n.in: !reference [.b, image]\n",
			want: want{value: "a:1", resolved: true},
		},
		{name: "reference tag on a string is left alone", yaml: ".in: !reference plain\n", want: want{value: "plain", resolved: true}},
		{name: "job the file doesn't have", yaml: ".in: !reference [.included, image]\n"},
		{name: "key the job doesn't have", yaml: ".a:\n  script: [x]\n.in: !reference [.a, image]\n"},
		{name: "reference to itself", yaml: ".in: !reference [.in]\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := config(t, tt.yaml)
			r, resolved := c.resolve(c.top(".in"))
			got := ""
			if r.node != nil {
				got = r.node.Value
			}
			assert.Equal(t, tt.want.value, got)
			assert.Equal(t, tt.want.resolved, resolved)
		})
	}
}

func TestConfigProblem(t *testing.T) {
	t.Parallel()
	type want struct {
		problems []Problem
	}
	tests := []struct {
		name  string
		lines []int
		want  want
	}{
		{name: "the line of the node and the message", lines: []int{3}, want: want{problems: []Problem{{Line: 3, Message: "m"}}}},
		{
			name:  "in the order of the calls",
			lines: []int{7, 3},
			want:  want{problems: []Problem{{Line: 7, Message: "m"}, {Line: 3, Message: "m"}}},
		},
		{
			name:  "the same problem once",
			lines: []int{3, 3, 7, 3},
			want:  want{problems: []Problem{{Line: 3, Message: "m"}, {Line: 7, Message: "m"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := &Config{}
			for _, line := range tt.lines {
				c.problem(ref{node: &yaml.Node{Line: line}}, "m")
			}
			assert.Equal(t, tt.want.problems, c.Plumber.Problems)
		})
	}
}

func TestBuild(t *testing.T) {
	t.Parallel()
	type want struct {
		dflt     *Image
		files    []string
		jobs     []Job
		problems []string
		error    string
	}
	own := func(src Source) Source {
		src.Own = true
		return src
	}
	from := func(kind, location string, src Source) Source {
		src.Origin = Origin{Kind: kind, Location: location}
		return src
	}
	tests := []struct {
		name     string
		main     string
		includes []Source
		want     want
	}{
		{
			name: "a project file overrides the component it includes, listed after it",
			main: "build: {}\n",
			includes: []Source{
				own(Decode("ci/a.yml", []byte("include:\n  component: c@1\nscan:\n  rules: [{when: never}]\n"))),
				from("component", "c@1", Decode("c@1", []byte("scan:\n  script: [s]\n"))),
			},
			want: want{files: []string{".gitlab-ci.yml", "ci/a.yml"}, jobs: []Job{
				{
					Name: "scan", Plumber: JobFacts{File: "ci/a.yml", Line: 3, InheritDefaultImage: true, Origin: "component", Include: "c@1", Overrides: []string{"rules", "when"}, InInclude: true, Scripts: []Script{{Text: "s", File: "c@1", Line: 2}}, RuleWhens: []Keyword{{Value: "never", File: "ci/a.yml", Line: 4}}, OwnRules: true},
				},
				{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Origin: Hardcoded}},
			}},
		},
		{
			name:     "the project redefines the rules of a template an included job extends",
			main:     ".base:\n  rules: [{when: never}]\n",
			includes: []Source{from("component", "c@1", Decode("c@1", []byte(".base:\n  rules: [{when: always}]\nscan:\n  extends: .base\n")))},
			want: want{files: []string{".gitlab-ci.yml"}, jobs: []Job{{
				Name: "scan", Plumber: JobFacts{File: "c@1", Line: 3, InheritDefaultImage: true, Origin: "component", Include: "c@1", InInclude: true, RuleWhens: []Keyword{{Value: "never", File: ".gitlab-ci.yml", Line: 2}}, OwnRules: true},
			}}},
		},
		{
			name:     "an included job keeps its rules over the template the project redefines",
			main:     ".base:\n  rules: [{when: never}]\n",
			includes: []Source{from("component", "c@1", Decode("c@1", []byte(".base: {}\nscan:\n  extends: .base\n  rules: [{when: always}]\n")))},
			want: want{files: []string{".gitlab-ci.yml"}, jobs: []Job{{
				Name: "scan", Plumber: JobFacts{File: "c@1", Line: 2, InheritDefaultImage: true, Origin: "component", Include: "c@1", InInclude: true, RuleWhens: []Keyword{{Value: "always", File: "c@1", Line: 4}}},
			}}},
		},
		{
			name:     "each job in the file that defines it, and the project's own files",
			main:     "include: ci/a.yml\nbuild:\n  image: b:1\n",
			includes: []Source{own(Decode("ci/a.yml", []byte("lint:\n  image: l:1\n"))), own(Decode("ci/a.yml", nil))},
			want: want{files: []string{".gitlab-ci.yml", "ci/a.yml"}, jobs: []Job{
				{Name: "lint", Plumber: JobFacts{File: "ci/a.yml", Line: 1, InheritDefaultImage: true, Origin: Hardcoded}, Image: &Image{Name: "l:1", Plumber: ImageFacts{File: "ci/a.yml", Line: 2}}},
				{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 2, InheritDefaultImage: true, Origin: Hardcoded}, Image: &Image{Name: "b:1", Plumber: ImageFacts{File: ".gitlab-ci.yml", Line: 3}}},
			}},
		},
		{
			name: "the main file merges over an include, and extends reaches into it",
			main: "test:\n  stage: t\nown:\n  extends: .base\n",
			includes: []Source{
				from("template", "Jobs/A.yml", Decode("a.yml", []byte("test:\n  image: a:1\n"))),
				from("component", "gitlab.com/g/c/base@1", Decode("b.yml", []byte("default:\n  image: d:1\n.base:\n  image: base:1\n"))),
			},
			want: want{
				files: []string{".gitlab-ci.yml"},
				dflt:  &Image{Name: "d:1", Plumber: ImageFacts{File: "b.yml", Line: 2}},
				jobs: []Job{
					{
						Name: "test", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Origin: "template", Include: "Jobs/A.yml", Overrides: []string{"stage"}, InInclude: true}, Image: &Image{Name: "a:1", Plumber: ImageFacts{File: "a.yml", Line: 2}},
					},
					{
						Name: "own", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 3, InheritDefaultImage: true, Origin: "component", Include: "gitlab.com/g/c/base@1"}, Image: &Image{Name: "base:1", Plumber: ImageFacts{File: "b.yml", Line: 4}},
					},
				},
			},
		},
		{
			name: "a later include wins",
			main: "",
			includes: []Source{
				Decode("a.yml", []byte("x:\n  image: a:1\n")),
				Decode("b.yml", []byte("\nx:\n  image: b:1\n")),
			},
			want: want{files: []string{".gitlab-ci.yml"}, jobs: []Job{{Name: "x", Plumber: JobFacts{File: "b.yml", Line: 2, InheritDefaultImage: true, InInclude: true}, Image: &Image{Name: "b:1", Plumber: ImageFacts{File: "b.yml", Line: 3}}}}},
		},
		{
			name: "an include that isn't valid is a problem, not an error",
			main: "build: {}\n",
			includes: []Source{
				Decode("bad.yml", []byte("x: [\n")),
				Decode("list.yml", []byte("- a\n")),
				Decode("empty.yml", nil),
				Decode("job.yml", []byte("j: 1\n")),
			},
			want: want{
				files: []string{".gitlab-ci.yml"},
				jobs:  []Job{{Name: "build", Plumber: JobFacts{File: ".gitlab-ci.yml", Line: 1, InheritDefaultImage: true, Origin: Hardcoded}}},
				problems: []string{
					"bad.yml: yaml: line 1: did not find expected node content",
					"list.yml: line 1: a CI configuration is a mapping",
					"job.yml: line 1: job j is a mapping",
				},
			},
		},
		{name: "invalid main file", main: "x: [\n", want: want{error: "parse .gitlab-ci.yml: yaml: line 1: did not find expected node content"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c, err := Build(Decode(".gitlab-ci.yml", []byte(tt.main)), tt.includes)
			if tt.want.error != "" {
				require.EqualError(t, err, tt.want.error)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want.dflt, c.Plumber.DefaultImage)
			assert.Equal(t, tt.want.files, c.Plumber.ProjectFiles)
			assert.Equal(t, tt.want.jobs, withoutKeywords(c.Jobs))
			var problems []string
			for _, p := range c.Plumber.Problems {
				problems = append(problems, p.String())
			}
			assert.Equal(t, tt.want.problems, problems)
		})
	}
}

func TestConfigJobImage(t *testing.T) {
	t.Parallel()
	own := &Image{Name: "node:22"}
	def := &Image{Name: "ruby:3"}
	tests := []struct {
		name string
		ci   *Config
		job  Job
		want *Image
	}{
		{name: "its own", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}, job: Job{Image: own, Plumber: JobFacts{InheritDefaultImage: true}}, want: own},
		{name: "the default", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}, job: Job{Plumber: JobFacts{InheritDefaultImage: true}}, want: def},
		{name: "the default, with the job's variables", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}, job: Job{Plumber: JobFacts{InheritDefaultImage: true, InheritedImage: own}}, want: own},
		{name: "an empty default", ci: &Config{Plumber: ConfigFacts{DefaultImage: &Image{}}}, job: Job{Plumber: JobFacts{InheritDefaultImage: true}}},
		{name: "an empty image takes the default", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}, job: Job{Image: &Image{}, Plumber: JobFacts{InheritDefaultImage: true}}, want: def},
		{name: "a chain that isn't resolved", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}, job: Job{Plumber: JobFacts{InheritDefaultImage: true, Unresolved: true}}},
		{name: "the default isn't inherited", ci: &Config{Plumber: ConfigFacts{DefaultImage: def}}},
		{name: "none", ci: &Config{}, job: Job{Plumber: JobFacts{InheritDefaultImage: true}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, tt.ci.JobImage(tt.job))
		})
	}
}
