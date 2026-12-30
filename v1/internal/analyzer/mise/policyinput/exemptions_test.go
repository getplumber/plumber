package policyinput

import (
	"testing"

	"github.com/stretchr/testify/assert"

	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestExemptionsOf(t *testing.T) {
	t.Parallel()
	assert.Equal(t, Exemptions{Packages: []string{}, Paths: []string{}}, ExemptionsOf(&configmise.Mise{}))
	assert.Equal(t, Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}, ExemptionsOf(&configmise.Mise{ExemptPackages: []string{"jq"}, ExemptPaths: []string{"a/**"}}))
}

func TestList(t *testing.T) {
	t.Parallel()
	assert.Equal(t, []string{}, List(nil))
	assert.Equal(t, []string{"a"}, List([]string{"a"}))
}
