package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestProvenance(t *testing.T) {
	t.Parallel()
	misetest.Input(t, Provenance(configmise.Provenance{Required: []string{"aqua:*"}}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &document.Document{}, `{"configs": [], "lockfile_entries": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "required": ["aqua:*"], "trusted": []}}`)
}
