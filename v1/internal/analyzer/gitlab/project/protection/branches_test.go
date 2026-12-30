package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

func TestBranches(t *testing.T) {
	t.Parallel()
	type want struct {
		name, policy string
		needs        []check.Need
	}
	tests := []struct {
		name string
		want want
	}{
		{
			name: "the branches, their rules and the project",
			want: want{name: "branches", policy: "gitlab.project.protection.branches", needs: []check.Need{need.Branches, need.ProtectedBranches, need.Project}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Branches(configproject.ProtectedBranches{})
			_, err := ck.Input(&document.Document{})
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs})
		})
	}
}

func TestBranchesOf(t *testing.T) {
	t.Parallel()
	cfg := configproject.ProtectedBranches{NamePatterns: []string{"main"}, MinPushAccessLevel: 40}
	rules := []model.BranchRule{{Pattern: "main"}}
	type want struct {
		input branchesInput
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the default branch from the project",
			doc:  &document.Document{Branches: []string{"main"}, BranchRules: rules, Project: &model.Project{DefaultBranch: "main"}},
			want: want{input: branchesInput{Branches: []string{"main"}, DefaultBranch: "main", Rules: rules, Config: cfg}},
		},
		{name: "no project", doc: &document.Document{}, want: want{input: branchesInput{Branches: []string{}, Rules: []model.BranchRule{}, Config: cfg}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, want{input: branchesOf(tt.doc, cfg)})
		})
	}
}
