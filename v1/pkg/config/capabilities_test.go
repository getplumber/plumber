package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCapabilitiesYAML(t *testing.T) {
	t.Parallel()
	got := CapabilitiesYAML()
	c, err := decode(t, string(got))
	require.NoError(t, err, "the output is a valid .plumber.yaml")
	assert.NotEmpty(t, c.Capabilities)
	got[0] = 0
	assert.NotEqual(t, got, CapabilitiesYAML())
}
