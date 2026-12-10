package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestSources checks that the pointer list keeps an empty list, which trusts
// no URL, apart from an absent one, which leaves the URLs unchecked.
func TestSources(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false}`, jsonOf(t, Sources{}))
	assert.JSONEq(t, `{"enabled": false, "trusted_registries": []}`, jsonOf(t, Sources{TrustedRegistries: &[]string{}}))
	assert.Equal(t, Sources{}, defaultSources())
}
