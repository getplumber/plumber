package gittest

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
)

//nolint:paralleltest // Isolate sets the git variables, which forbids t.Parallel
func TestIsolate(t *testing.T) {
	Isolate(t)
	assert.Equal(t, os.DevNull, os.Getenv("GIT_CONFIG_GLOBAL"))
	assert.Equal(t, "1", os.Getenv("GIT_CONFIG_NOSYSTEM"))
}

//nolint:paralleltest // Isolate sets the git variables, which forbids t.Parallel
func TestRun(t *testing.T) {
	Isolate(t)
	dir := t.TempDir()
	Run(t, dir, "init", "-q")
	Run(t, dir, "commit", "-q", "--allow-empty", "-m", "first")
	assert.Equal(t, "main", Run(t, dir, "branch", "--show-current"))
	assert.Equal(t, "t: first", Run(t, dir, "log", "-1", "--format=%an: %s"))
}
