package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/config/control"
)

func TestChecksums(t *testing.T) {
	t.Parallel()
	misetest.Input(t, Checksums(control.Toggle{}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &document.Document{}, `{"configs": [], "lockfiles": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`)
}
