package protection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
)

func TestBranches(t *testing.T) {
	t.Parallel()
	cfg := configrepository.ProtectedBranches{NamePatterns: []string{"main"}}
	type want struct {
		name, policy string
		needs        []check.Need
		input        any
	}
	tests := []struct {
		name string
		doc  *document.Document
		want want
	}{
		{
			name: "the branches and the default one",
			doc:  &document.Document{DefaultBranch: "main", Branches: []model.Branch{{Name: "main"}}},
			want: want{
				name: "branches", policy: "github.repository.protection.branches", needs: []check.Need{need.Branches},
				input: branchesInput{Branches: []model.Branch{{Name: "main"}}, DefaultBranch: "main", Config: cfg},
			},
		},
		{
			name: "nothing read",
			doc:  &document.Document{},
			want: want{
				name: "branches", policy: "github.repository.protection.branches", needs: []check.Need{need.Branches},
				input: branchesInput{Branches: []model.Branch{}, Config: cfg},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ck := Branches(cfg)
			input, err := ck.Input(tt.doc)
			require.NoError(t, err)
			assert.Equal(t, tt.want, want{name: ck.Name, policy: ck.Policy, needs: ck.Needs, input: input})
		})
	}
}
