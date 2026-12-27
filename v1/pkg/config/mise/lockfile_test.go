package mise

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLockfileTrusted(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{"slsa", "github-attestations", "cosign", "minisign"}, Lockfile{}.Trusted())
	assert.Empty(t, Lockfile{TrustedProvenance: &[]string{}}.Trusted())
}

func TestLockfile(t *testing.T) {
	t.Parallel()
	assert.JSONEq(t, `{"enabled": false, "require_checksums": false}`, jsonOf(t, Lockfile{}))
	assert.JSONEq(t, `{"enabled": false, "require_checksums": false, "trusted_provenance": []}`, jsonOf(t, Lockfile{TrustedProvenance: &[]string{}}))
	assert.JSONEq(t, `{"enabled": true, "require_checksums": true}`, jsonOf(t, defaultLockfile()))
}
