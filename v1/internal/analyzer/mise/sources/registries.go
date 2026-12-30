package sources

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

func Registries(cfg, tools configmise.Trust, exempt policyinput.Exemptions) check.Check {
	return check.New("registries", "mise.sources.registries", cfg, func(doc *document.Document) (any, error) {
		return trustedInputOf(doc, cfg.Trusted, tools, exempt), nil
	}).WithNeeds(need.Configs, need.Lockfiles, need.LocalLockfiles)
}
