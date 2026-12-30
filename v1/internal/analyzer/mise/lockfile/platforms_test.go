package lockfile

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestPlatforms(t *testing.T) {
	t.Parallel()
	misetest.Input(t, Platforms(configmise.Platforms{Required: []string{"linux-x64"}}, policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}), &document.Document{}, `{"configs": [], "lockfile_entries": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "required": ["linux-x64"]}}`)
}
