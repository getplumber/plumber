package project

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/config/configtest"
)

func TestMergeRequest(t *testing.T) {
	t.Parallel()
	assert.ElementsMatch(t, []string{"enabled", "minimum_approvals", "approval_coverage", "approval_settings", "merge_settings"}, configtest.Keys[MergeRequest]())
}
