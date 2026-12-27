package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestReferenceOwn(t *testing.T) {
	t.Parallel()
	type want struct {
		own bool
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{name: "a directory of the analyzed repository", ref: Reference{Path: "ci"}, want: want{own: true}},
		{name: "another repository", ref: Reference{Owner: "acme", Repo: "setup", Ref: "v1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.own, tt.ref.Own())
		})
	}
}

func TestReferenceString(t *testing.T) {
	t.Parallel()
	type want struct {
		text string
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{name: "own", ref: Reference{Path: "ci/build"}, want: want{text: "./ci/build"}},
		{name: "root of a repository", ref: Reference{Owner: "Acme", Repo: "setup", Ref: "v1"}, want: want{text: "Acme/setup@v1"}},
		{name: "directory of a repository", ref: Reference{Owner: "acme", Repo: "ci", Path: "a/b", Ref: "v1"}, want: want{text: "acme/ci/a/b@v1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.text, tt.ref.String())
		})
	}
}

func TestReferenceName(t *testing.T) {
	t.Parallel()
	type want struct {
		name string
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{name: "own", ref: Reference{Path: "ci/build"}, want: want{name: "./ci/build"}},
		{name: "another repository, with no ref", ref: Reference{Owner: "acme", Repo: "ci", Path: "a", Ref: "v1"}, want: want{name: "acme/ci/a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.name, tt.ref.Name())
		})
	}
}

func TestReferenceKey(t *testing.T) {
	t.Parallel()
	type want struct {
		key string
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{
			name: "owner and repository in lower case, path and ref as written",
			ref:  Reference{Owner: "Acme", Repo: "Setup", Path: "Sub", Ref: "V1"},
			want: want{key: "acme/setup/Sub@V1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.key, tt.ref.Key())
		})
	}
}

func TestActionReference(t *testing.T) {
	t.Parallel()
	from := Reference{Owner: "acme", Repo: "ci", Path: "outer", Ref: "v2"}
	type want struct {
		ref Reference
		ok  bool
	}
	tests := []struct {
		name string
		uses string
		from Reference
		want want
	}{
		{name: "root of a repository", uses: "acme/setup@v1", want: want{ref: Reference{Owner: "acme", Repo: "setup", Ref: "v1"}, ok: true}},
		{name: "directory", uses: "acme/ci/a/b@v1", want: want{ref: Reference{Owner: "acme", Repo: "ci", Path: "a/b", Ref: "v1"}, ok: true}},
		{name: "ref with a slash and an @", uses: "acme/ci@pkg/a@1.0", want: want{ref: Reference{Owner: "acme", Repo: "ci", Ref: "pkg/a@1.0"}, ok: true}},
		{name: "owner with an underscore", uses: "me_acme/ci@v1", want: want{ref: Reference{Owner: "me_acme", Repo: "ci", Ref: "v1"}, ok: true}},
		{name: "./ is in the workspace", uses: "./ci/build/", want: want{ref: Reference{Path: "ci/build"}, ok: true}},
		{name: "./ in an import is in the workspace too", uses: "./ci", from: from, want: want{ref: Reference{Path: "ci"}, ok: true}},
		{name: "root of the workspace", uses: "./", want: want{ref: Reference{}, ok: true}},
		{name: "$/ is in the repository of the import", uses: "$/inner", from: from, want: want{ref: Reference{Owner: "acme", Repo: "ci", Path: "inner", Ref: "v2"}, ok: true}},
		{name: "$/ in the analyzed repository", uses: "$/ci", want: want{ref: Reference{Path: "ci"}, ok: true}},
		{name: "path out of the workspace", uses: "./../x"},
		{name: "path out of the repository", uses: "acme/ci/../../x@v1"},
		{name: "docker image", uses: "docker://alpine:3"},
		{name: "expression", uses: "${{ matrix.action }}"},
		{name: "expression in the ref", uses: "acme/ci@${{ matrix.ref }}"},
		{name: "no ref", uses: "acme/ci"},
		{name: "ref that git refuses", uses: "acme/ci@v1^{tree}"},
		{name: "ref with a path", uses: "acme/ci@v1:secret"},
		{name: "ref with ..", uses: "acme/ci@a..b"},
		{name: "no repository", uses: "acme@v1"},
		{name: "empty"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, ok := ActionReference(tt.uses, tt.from)
			assert.Equal(t, tt.want.ok, ok)
			if ok {
				assert.Equal(t, tt.want.ref, ref)
			}
		})
	}
}

func TestWorkflowReference(t *testing.T) {
	t.Parallel()
	from := Reference{Owner: "acme", Repo: "ci", Path: ".github/workflows/a.yml", Ref: "v2"}
	type want struct {
		ref Reference
		ok  bool
	}
	tests := []struct {
		name string
		uses string
		from Reference
		want want
	}{
		{
			name: "another repository",
			uses: "acme/ci/.github/workflows/b.yml@v1",
			want: want{ref: Reference{Owner: "acme", Repo: "ci", Path: ".github/workflows/b.yml", Ref: "v1"}, ok: true},
		},
		{name: "own", uses: "./.github/workflows/b.yaml", want: want{ref: Reference{Path: ".github/workflows/b.yaml"}, ok: true}},
		{
			name: "./ in an import is in its repository",
			uses: "./.github/workflows/b.yml",
			from: from,
			want: want{ref: Reference{Owner: "acme", Repo: "ci", Path: ".github/workflows/b.yml", Ref: "v2"}, ok: true},
		},
		{
			name: "$/ in an import",
			uses: "$/.github/workflows/b.yml",
			from: from,
			want: want{ref: Reference{Owner: "acme", Repo: "ci", Path: ".github/workflows/b.yml", Ref: "v2"}, ok: true},
		},
		{name: "not a workflow", uses: "acme/ci@v1"},
		{name: "path out of the repository", uses: "./../b.yml"},
		{name: "no call"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ref, ok := WorkflowReference(tt.uses, tt.from)
			assert.Equal(t, tt.want.ok, ok)
			if ok {
				assert.Equal(t, tt.want.ref, ref)
			}
		})
	}
}

func TestIsWorkflowFile(t *testing.T) {
	t.Parallel()
	type want struct {
		workflow bool
	}
	tests := []struct {
		name string
		file string
		want want
	}{
		{name: "yml", file: "a.yml", want: want{workflow: true}},
		{name: "yaml", file: "a.yaml", want: want{workflow: true}},
		{name: "another file", file: "a.md"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.workflow, IsWorkflowFile(tt.file))
		})
	}
}

func TestFoldName(t *testing.T) {
	t.Parallel()
	type want struct {
		name string
	}
	tests := []struct {
		name string
		uses string
		want want
	}{
		{name: "owner and repository", uses: "Acme/CI/Sub/Dir", want: want{name: "acme/ci/Sub/Dir"}},
		{name: "a local path keeps its case", uses: "./CI/Sub", want: want{name: "./CI/Sub"}},
		{name: "one segment", uses: "Acme", want: want{name: "Acme"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.name, FoldName(tt.uses))
		})
	}
}

func TestSplitUses(t *testing.T) {
	t.Parallel()
	type want struct {
		parts [4]string
	}
	tests := []struct {
		name string
		uses string
		want want
	}{
		{name: "a directory", uses: "acme/ci/a/b@v1", want: want{parts: [4]string{"acme", "ci", "a/b", "v1"}}},
		{name: "no ref", uses: "acme/ci", want: want{parts: [4]string{"acme", "ci", "", ""}}},
		{name: "a ref with a slash and an @", uses: "acme/ci@a/b@1", want: want{parts: [4]string{"acme", "ci", "", "a/b@1"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			owner, repo, dir, ref := SplitUses(tt.uses)
			got := [4]string{owner, repo, dir, ref}
			assert.Equal(t, tt.want.parts, got)
		})
	}
}

func TestIsLocal(t *testing.T) {
	t.Parallel()
	type want struct {
		local bool
	}
	tests := []struct {
		name string
		uses string
		want want
	}{
		{name: "another repository", uses: "acme/a@v1"},
		{name: "no slash", uses: "acme"},
		{name: "a path", uses: "./setup", want: want{local: true}},
		{name: "a path from the root", uses: "/setup", want: want{local: true}},
		{name: "a path of the same repository", uses: "$/setup", want: want{local: true}},
		{name: "an image", uses: "docker://alpine", want: want{local: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.local, IsLocal(tt.uses))
		})
	}
}
