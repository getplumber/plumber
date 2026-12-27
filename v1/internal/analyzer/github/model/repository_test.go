package model

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGitObjectCommit(t *testing.T) {
	t.Parallel()
	type want struct {
		commit string
	}
	tests := []struct {
		name   string
		object *GitObject
		want   want
	}{
		{name: "none"},
		{name: "a commit", object: &GitObject{Typename: "Commit", OID: "abc"}, want: want{commit: "abc"}},
		{
			name: "a tag of a tag",
			object: &GitObject{Typename: "Tag", OID: "1", Target: &GitObject{
				Typename: "Tag", OID: "2", Target: &GitObject{Typename: "Commit", OID: "abc"},
			}},
			want: want{commit: "abc"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.commit, tt.object.Commit())
		})
	}
}

func TestReferenceRepository(t *testing.T) {
	t.Parallel()
	type want struct {
		repository string
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{name: "in lower case, with no path", ref: Reference{Owner: "Acme", Repo: "CI", Path: "Sub", Ref: "V1"}, want: want{repository: "acme/ci"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.repository, tt.ref.Repository())
		})
	}
}

func TestReferenceRevision(t *testing.T) {
	t.Parallel()
	type want struct {
		revision string
	}
	tests := []struct {
		name string
		ref  Reference
		want want
	}{
		{name: "the ref keeps its case", ref: Reference{Owner: "Acme", Repo: "CI", Path: "Sub", Ref: "V1"}, want: want{revision: "acme/ci@V1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want.revision, tt.ref.Revision())
		})
	}
}
