package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type provenanceInput struct {
	Configs   []installingConfig          `json:"configs"`
	Lockfiles map[string]map[string]entry `json:"lockfiles"`
	Config    provenanceSettings          `json:"config"`
}

type provenanceSettings struct {
	shape.Exemptions

	Required []string `json:"required"`
	Trusted  []string `json:"trusted"`
}

func Provenance(cfg configmise.Provenance, exempt shape.Exemptions) check.Check {
	return check.New("provenance", "mise.lockfile.provenance", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return provenanceInput{Configs: configs, Lockfiles: lockfiles, Config: provenanceSettings{Exemptions: exempt, Required: shape.List(cfg.Required), Trusted: shape.List(cfg.Trusted)}}, nil
	}).Reads(need.Configs, need.Lockfiles)
}
