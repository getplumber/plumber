package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

func TestChecksums(t *testing.T) {
	t.Parallel()
	misetest.Input(t, Checksums(control.Toggle{}, shape.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &document.Document{}, `{"configs": [], "lockfiles": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"]}}`)
}
