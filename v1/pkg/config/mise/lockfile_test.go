package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestLockfile checks that the pointer list keeps an empty list, which trusts
// no kind, apart from an absent one, which means the built-in list.
func TestLockfile(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false, "require_checksums": false}`, jsonOf(t, Lockfile{}))
	assert.JSONEq(t, `{"enabled": false, "require_checksums": false, "trusted_provenance": []}`, jsonOf(t, Lockfile{TrustedProvenance: &[]string{}}))
	assert.JSONEq(t, `{"enabled": true, "require_checksums": true}`, jsonOf(t, defaultLockfile()))
}
