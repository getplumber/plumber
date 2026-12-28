package sources

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func Options(cfg, tools configmise.Trust, exempt shape.Exemptions) check.Check {
	return check.New("options", "mise.sources.options", cfg, func(doc *document.Document) (any, error) {
		return trustedInputOf(doc, cfg.Trusted, tools, exempt), nil
	}).Reads(need.Configs, need.Lockfiles, need.LocalLockfiles)
}
