package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCapabilitiesYAML(t *testing.T) {
	t.Parallel()
	got := CapabilitiesYAML()
	c := Default()
	require.NoError(t, Decode(readSettings(t, string(got)), c), "the output is a valid .plumber.yaml")
	assert.NotEmpty(t, c.Capabilities)
	got[0] = 0
	assert.NotEqual(t, got, CapabilitiesYAML())
}
