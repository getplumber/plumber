package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func TestProvenance(t *testing.T) {
	t.Parallel()
	misetest.Input(t, Provenance(configmise.Provenance{Required: []string{"aqua:*"}}, shape.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &document.Document{}, `{"configs": [], "lockfiles": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "required": ["aqua:*"], "trusted": []}}`)
}
