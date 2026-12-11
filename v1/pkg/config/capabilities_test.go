package config

import (
	"bytes"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCapabilitiesYAML(t *testing.T) {
	t.Parallel()
	got := CapabilitiesYAML()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(bytes.NewReader(got)))
	c := Default()
	require.NoError(t, Decode(v.AllSettings(), c), "the output is a valid .plumber.yaml")
	assert.NotEmpty(t, c.Capabilities)
	got[0] = 0
	assert.NotEqual(t, got, CapabilitiesYAML())
}
