package control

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
		{name: "branches", issues: BranchesIssues(), want: []string{"ISSUE-501", "ISSUE-505"}},
		{name: "tags", issues: TagsIssues(), want: []string{"ISSUE-510"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, issueCodes(tt.issues))
		})
	}
}
