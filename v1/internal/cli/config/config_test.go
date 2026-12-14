package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewCmd(t *testing.T) {
	t.Parallel()
	stdout, err := execute(t)
	require.NoError(t, err)
	assert.Contains(t, stdout, "validate")
}
