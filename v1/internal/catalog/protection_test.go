package catalog

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestProtectionIssues(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		issues []Issue
		want   []string
	}{
		{name: "branches", issues: BranchesIssues("X-1", "X-2"), want: []string{"X-1", "X-2"}},
		{name: "tags", issues: TagsIssues("X-1"), want: []string{"X-1"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, issueCodes(tt.issues))
		})
	}
}
