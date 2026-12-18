package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestKind(t *testing.T) {
	t.Parallel()
	type want struct {
		kind string
	}
	tests := []struct {
		name string
		typ  string
		want want
	}{
		{name: "a file of another project", typ: "file", want: want{kind: "project"}},
		{name: "any other type as is", typ: "component", want: want{kind: "component"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.kind, Kind(tt.typ))
		})
	}
}

func TestNewIncluded(t *testing.T) {
	t.Parallel()
	type want struct {
		included Included
	}
	tests := []struct {
		name                string
		kind, location, ref string
		want                want
	}{
		{
			name: "a component, without its host and version", kind: "component", location: "gitlab.com/components/sast/sast@1.2",
			want: want{included: Included{Kind: "component", Location: "gitlab.com/components/sast/sast@1.2", Path: "components/sast/sast", Ref: "1.2"}},
		},
		{
			name: "a component on the server's host", kind: "component", location: "$CI_SERVER_FQDN/g/c/scan@~latest",
			want: want{included: Included{Kind: "component", Location: "$CI_SERVER_FQDN/g/c/scan@~latest", Path: "g/c/scan", Ref: "~latest"}},
		},
		{
			name: "a component on the server's host name", kind: "component", location: "$CI_SERVER_HOST/g/c/scan@1",
			want: want{included: Included{Kind: "component", Location: "$CI_SERVER_HOST/g/c/scan@1", Path: "g/c/scan", Ref: "1"}},
		},
		{
			name: "a template, also without its extension", kind: "template", location: "Jobs/SAST.gitlab-ci.yml",
			want: want{included: Included{Kind: "template", Location: "Jobs/SAST.gitlab-ci.yml", Path: "Jobs/SAST.gitlab-ci.yml", AltPath: "Jobs/SAST.gitlab-ci"}},
		},
		{
			name: "a project file on a template ref", kind: "project", location: "/go.yaml", ref: "templates/go/go@0.1.0",
			want: want{included: Included{Kind: "project", Location: "/go.yaml", Path: "/go.yaml", AltPath: "/go", TemplatePath: "templates/go/go", Ref: "templates/go/go@0.1.0"}},
		},
		{
			name: "a project file on a ref with no template", kind: "project", location: "/a.json", ref: "main",
			want: want{included: Included{Kind: "project", Location: "/a.json", Path: "/a.json", Ref: "main"}},
		},
		{
			name: "a ref with two @ isn't a template ref", kind: "project", location: "/a.json", ref: "a@b@c",
			want: want{included: Included{Kind: "project", Location: "/a.json", Path: "/a.json", Ref: "a@b@c"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.included, NewIncluded(tt.kind, tt.location, tt.ref))
		})
	}
}

func TestSourceIncluded(t *testing.T) {
	t.Parallel()
	type want struct {
		included []Included
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no include", yaml: "build: {}\n"},
		{name: "one local path", yaml: "include: ci/a.yml\n", want: want{included: []Included{at(NewIncluded("local", "ci/a.yml", ""), "ci.yml", 1)}}},
		{
			name: "a list of every kind",
			yaml: "include:\n  - https://x/r.yml\n  - local: b.yml\n  - remote: http://x/s.yml\n  - template: T.yml\n  - component: c@1\n" +
				"  - project: g/p\n    ref: t/x@1\n    file: [x.yml, [y]]\n  - project: g/p\n    file: z.yml\n  - project: g/p\n  - {}\n",
			want: want{included: []Included{
				at(NewIncluded("remote", "https://x/r.yml", ""), "ci.yml", 2),
				at(NewIncluded("local", "b.yml", ""), "ci.yml", 3),
				at(NewIncluded("remote", "http://x/s.yml", ""), "ci.yml", 4),
				at(NewIncluded("template", "T.yml", ""), "ci.yml", 5),
				at(NewIncluded("component", "c@1", ""), "ci.yml", 6),
				at(NewIncluded("project", "x.yml", "t/x@1"), "ci.yml", 8),
				at(NewIncluded("project", "z.yml", ""), "ci.yml", 11),
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.included, Decode("ci.yml", []byte(tt.yaml)).Included())
		})
	}
}

func at(inc Included, file string, line int) Included {
	inc.File, inc.Line = file, line
	return inc
}

func TestIncludedEntry(t *testing.T) {
	t.Parallel()
	own := []Included{at(NewIncluded("local", "/ci/a.yml", ""), "ci.yml", 2), at(NewIncluded("component", "${CI_SERVER_FQDN}/c/s/s@1", ""), "ci/a.yml", 4)}
	type want struct {
		file string
		line int
	}
	tests := []struct {
		name     string
		included Included
		want     want
	}{
		{name: "a local file, with or without its leading slash", included: NewIncluded("local", "ci/a.yml", ""), want: want{file: "ci.yml", line: 2}},
		{name: "a component, by its path", included: NewIncluded("component", "gitlab.com/c/s/s@1", ""), want: want{file: "ci/a.yml", line: 4}},
		{name: "same path, other kind", included: NewIncluded("template", "ci/a.yml", "")},
		{name: "no entry", included: NewIncluded("remote", "https://x/r.yml", "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file, line := tt.included.Entry(own)
			assert.Equal(t, tt.want, want{file: file, line: line})
		})
	}
}
