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

func TestNewIncludeEntry(t *testing.T) {
	t.Parallel()
	type want struct {
		included IncludeEntry
	}
	tests := []struct {
		name                string
		kind, location, ref string
		want                want
	}{
		{
			name: "a component, without its host and version", kind: "component", location: "gitlab.com/components/sast/sast@1.2",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "component", Path: "components/sast/sast", Names: []string{"components/sast/sast", "gitlab.com/components/sast/sast@1.2"}}, Location: "gitlab.com/components/sast/sast@1.2", Ref: "1.2"}},
		},
		{
			name: "a component on the server's host", kind: "component", location: "$CI_SERVER_FQDN/g/c/scan@~latest",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "component", Path: "g/c/scan", Names: []string{"g/c/scan", "$CI_SERVER_FQDN/g/c/scan@~latest"}}, Location: "$CI_SERVER_FQDN/g/c/scan@~latest", Ref: "~latest"}},
		},
		{
			name: "a component on the server's host name", kind: "component", location: "$CI_SERVER_HOST/g/c/scan@1",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "component", Path: "g/c/scan", Names: []string{"g/c/scan", "$CI_SERVER_HOST/g/c/scan@1"}}, Location: "$CI_SERVER_HOST/g/c/scan@1", Ref: "1"}},
		},
		{
			name: "a component on a host with a port and no dot", kind: "component", location: "gitlab-internal:8443/components/sast/sast@1",
			want: want{included: IncludeEntry{
				Plumber: IncludeEntryFacts{Kind: "component", Path: "components/sast/sast", Names: []string{"components/sast/sast", "gitlab-internal:8443/components/sast/sast@1"}}, Location: "gitlab-internal:8443/components/sast/sast@1", Ref: "1",
			}},
		},
		{
			name: "a local file in a folder with a dot keeps its folder", kind: "local", location: "configs.d/build.yml",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "local", Path: "configs.d/build.yml", Names: []string{"configs.d/build.yml", "configs.d/build"}}, Location: "configs.d/build.yml"}},
		},
		{
			name: "a template, also without its extension", kind: "template", location: "Jobs/SAST.gitlab-ci.yml",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "template", Path: "Jobs/SAST.gitlab-ci.yml", Names: []string{"Jobs/SAST.gitlab-ci.yml", "Jobs/SAST.gitlab-ci"}}, Location: "Jobs/SAST.gitlab-ci.yml"}},
		},
		{
			name: "a project file on a template ref", kind: "project", location: "/go.yaml", ref: "templates/go/go@0.1.0",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "project", Path: "/go.yaml", Names: []string{"/go.yaml", "/go", "templates/go/go"}}, Location: "/go.yaml", Ref: "templates/go/go@0.1.0"}},
		},
		{
			name: "a project file on a ref with no template", kind: "project", location: "/a.json", ref: "main",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "project", Path: "/a.json", Names: []string{"/a.json"}}, Location: "/a.json", Ref: "main"}},
		},
		{
			name: "a ref with two @ isn't a template ref", kind: "project", location: "/a.json", ref: "a@b@c",
			want: want{included: IncludeEntry{Plumber: IncludeEntryFacts{Kind: "project", Path: "/a.json", Names: []string{"/a.json"}}, Location: "/a.json", Ref: "a@b@c"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.included, NewIncludeEntry(tt.kind, tt.location, tt.ref))
		})
	}
}

func TestSourceIncludeEntries(t *testing.T) {
	t.Parallel()
	at := func(inc IncludeEntry, line int) IncludeEntry {
		inc.Plumber.File, inc.Plumber.Line = "ci.yml", line
		if inc.Plumber.Kind == "project" {
			inc.Project = "g/p"
		}
		return inc
	}
	checked := func(inc IncludeEntry) IncludeEntry {
		inc.Integrity = "sha256-x"
		return inc
	}
	type want struct {
		included []IncludeEntry
	}
	tests := []struct {
		name string
		yaml string
		want want
	}{
		{name: "no include", yaml: "build: {}\n"},
		{name: "one local path", yaml: "include: ci/a.yml\n", want: want{included: []IncludeEntry{at(NewIncludeEntry("local", "ci/a.yml", ""), 1)}}},
		{
			name: "a list of every kind",
			yaml: "include:\n  - https://x/r.yml\n  - local: b.yml\n  - remote: http://x/s.yml\n    integrity: sha256-x\n  - template: T.yml\n  - component: c@1\n" +
				"  - project: g/p\n    ref: t/x@1\n    file: [x.yml, [y]]\n  - project: g/p\n    file: z.yml\n  - project: g/p\n  - {}\n",
			want: want{included: []IncludeEntry{
				at(NewIncludeEntry("remote", "https://x/r.yml", ""), 2),
				at(NewIncludeEntry("local", "b.yml", ""), 3),
				checked(at(NewIncludeEntry("remote", "http://x/s.yml", ""), 4)),
				at(NewIncludeEntry("template", "T.yml", ""), 6),
				at(NewIncludeEntry("component", "c@1", ""), 7),
				at(NewIncludeEntry("project", "x.yml", "t/x@1"), 9),
				at(NewIncludeEntry("project", "z.yml", ""), 12),
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.included, Decode("ci.yml", []byte(tt.yaml)).IncludeEntries())
		})
	}
}

func TestIncludeEntryWrittenAt(t *testing.T) {
	t.Parallel()
	own := Decode("ci.yml", []byte("include:\n  - local: a.yml\n  - project: g/p\n    ref: main\n    file: /t.yml\n"+
		"  - project: g/q\n    ref: v1\n    file: /t.yml\n  - component: h/c/scan@1\n  - component: h/c/scan@2\n"+
		"  - project: g/r\n    file: /t.yml\n  - project: g/s\n    ref: $LIB_REF\n    file: /t.yml\n"+
		"  - project: $GROUP/v\n    ref: v1\n    file: /t.yml\n  - component: $CI_SERVER_FQDN/$GROUP/lint@1\n  - remote: https://$HOST/r.yml\n")).IncludeEntries()
	of := func(project string, inc IncludeEntry) IncludeEntry {
		inc.Project = project
		return inc
	}
	type want struct {
		file string
		line int
	}
	tests := []struct {
		name     string
		included IncludeEntry
		want     want
	}{
		{name: "an include the project's files write", included: of("G/P", NewIncludeEntry("project", "t.yml", "main")), want: want{file: "ci.yml", line: 4}},
		{name: "the same file of another project and ref", included: of("g/q", NewIncludeEntry("project", "/t.yml", "v1")), want: want{file: "ci.yml", line: 7}},
		{name: "a component by its version", included: NewIncludeEntry("component", "h/c/scan@2", ""), want: want{file: "ci.yml", line: 10}},
		{name: "a local include", included: NewIncludeEntry("local", "/a.yml", ""), want: want{file: "ci.yml", line: 2}},
		{name: "a project include with no ref, which GitLab reads at HEAD", included: of("g/r", NewIncludeEntry("project", "/t.yml", "HEAD")), want: want{file: "ci.yml", line: 12}},
		{name: "a project include with a variable ref", included: of("g/s", NewIncludeEntry("project", "/t.yml", "v2")), want: want{file: "ci.yml", line: 14}},
		{name: "a project with a variable", included: of("g/v", NewIncludeEntry("project", "/t.yml", "v1")), want: want{file: "ci.yml", line: 17}},
		{name: "a component with variables", included: NewIncludeEntry("component", "h/g/lint@1", ""), want: want{file: "ci.yml", line: 19}},
		{name: "a remote file with a variable", included: NewIncludeEntry("remote", "https://x/r.yml", ""), want: want{file: "ci.yml", line: 20}},
		{name: "the same file at another ref", included: of("g/q", NewIncludeEntry("project", "/t.yml", "v9"))},
		{name: "an include no file of the project writes", included: NewIncludeEntry("template", "T.yml", "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			file, line := tt.included.WrittenAt(own)
			assert.Equal(t, tt.want, want{file: file, line: line})
		})
	}
}

func TestPinnedVersion(t *testing.T) {
	t.Parallel()
	type want struct {
		name, version string
		ok            bool
	}
	tests := []struct {
		name string
		ref  string
		want want
	}{
		{name: "a name and a version", ref: "templates/go@1.2.0", want: want{name: "templates/go", version: "1.2.0", ok: true}},
		{name: "a branch", ref: "main"},
		{name: "two @", ref: "a@b@1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			name, version, ok := PinnedVersion(tt.ref)
			assert.Equal(t, tt.want, want{name: name, version: version, ok: ok})
		})
	}
}

func TestIncludeEntryIntegrityIn(t *testing.T) {
	t.Parallel()
	written := Decode("ci.yml", []byte("include:\n  - remote: https://x/a.yml\n    integrity: sha256-a\n  - remote: https://x/b.yml\n    integrity: sha256-b\n"+
		"  - remote: https://x/b.yml\n  - remote: https://x/$DIR/c+.yml\n    integrity: sha256-c\n  - remote: \"https://x/$[[ inputs.name ]]/d.yml\"\n    integrity: sha256-d\n  - remote: $URL\n")).IncludeEntries()
	type want struct {
		integrity string
	}
	tests := []struct {
		name     string
		location string
		want     want
	}{
		{name: "a file with its hash", location: "https://x/a.yml", want: want{"sha256-a"}},
		{name: "a file that is also included without it", location: "https://x/b.yml"},
		{name: "a variable that could be this file, without its hash", location: "https://x/ci/c+.yml"},
		{name: "a file that only the variable names", location: "https://x/e.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{NewIncludeEntry("remote", tt.location, "").IntegrityIn(written)})
		})
	}
}

func TestResolvesTo(t *testing.T) {
	t.Parallel()
	type want struct {
		same bool
	}
	tests := []struct {
		name    string
		written string
		want    want
	}{
		{name: "the same text", written: "https://x/ci/c+.yml", want: want{true}},
		{name: "a variable", written: "https://x/$DIR/c+.yml", want: want{true}},
		{name: "a variable in braces", written: "https://${HOST}/ci/c+.yml", want: want{true}},
		{name: "an input", written: "https://x/$[[ inputs.name ]]/c+.yml", want: want{true}},
		{name: "another file", written: "https://x/$DIR/d.yml"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{resolvesTo(tt.written, "https://x/ci/c+.yml")})
		})
	}
}
