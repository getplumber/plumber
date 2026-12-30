package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type provenanceInput struct {
	Configs         []installingConfig          `json:"configs"`
	LockfileEntries map[string]map[string]entry `json:"lockfile_entries"`
	Config          provenanceSettings          `json:"config"`
}

type provenanceSettings struct {
	policyinput.Exemptions

	Required []string `json:"required"`
	Trusted  []string `json:"trusted"`
}

func Provenance(cfg configmise.Provenance, exempt policyinput.Exemptions) check.Check {
	return check.New("provenance", "mise.lockfile.provenance", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return provenanceInput{Configs: configs, LockfileEntries: lockfiles, Config: provenanceSettings{Exemptions: exempt, Required: policyinput.List(cfg.Required), Trusted: policyinput.List(cfg.Trusted)}}, nil
	}).WithNeeds(need.Configs, need.Lockfiles)
}
