package need

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

func TestNeeds(t *testing.T) {
	t.Parallel()
	assert.Equal(t, check.Need{Name: "configs", Paths: model.ConfigPatterns, Offline: true}, Configs)
	assert.Equal(t, check.Need{Name: "lockfiles", Paths: []string{"mise.lock", "mise.*.lock"}, Offline: true}, Lockfiles)
	assert.Equal(t, check.Need{Name: "local_lockfiles", Paths: Lockfiles.Paths, Offline: true}, LocalLockfiles)
	assert.Equal(t, check.Need{Name: "tasks", Paths: []string{"**/mise-tasks", "**/.mise-tasks", "**/.mise/tasks", "**/.config/mise/tasks", "**/mise/tasks"}, Offline: true}, Tasks)
	assert.Equal(t, check.Need{Name: "tool_versions", Paths: []string{".tool-versions"}, Offline: true}, ToolVersions)
}
