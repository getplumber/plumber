package sources

import (
	"testing"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/misetest"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func TestRegistries(t *testing.T) {
	t.Parallel()
	cfg := configmise.Trust{Trusted: []string{"u"}}
	on := configmise.Trust{Enabled: true, Trusted: []string{"t"}}
	exempt := policyinput.Exemptions{Packages: []string{"jq"}, Paths: []string{"a/**"}}
	misetest.Input(t, Registries(cfg, on, exempt), &document.Document{}, `{"configs": [], "lockfile_sources": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "trusted": ["u"], "trusted_tools": ["t"]}}`)
	misetest.Input(t, Registries(cfg, configmise.Trust{Trusted: []string{"t"}}, exempt), &document.Document{}, `{"configs": [], "lockfile_sources": {}, "config": {"exempt_packages": ["jq"], "exempt_paths": ["a/**"], "trusted": ["u"], "trusted_tools": null}}`)
}
