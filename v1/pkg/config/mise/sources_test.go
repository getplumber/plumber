package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSources(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Sources{}))
	assert.JSONEq(t, `{"enabled": false, "trusted_registries": []}`, jsonOf(t, Sources{TrustedRegistries: &[]string{}}))
	assert.Equal(t, Sources{}, defaultSources())
	assert.Equal(t, "sources", sources().Name)
}
