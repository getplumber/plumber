package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type platformsInput struct {
	Configs         []installingConfig          `json:"configs"`
	LockfileEntries map[string]map[string]entry `json:"lockfile_entries"`
	Config          platformsSettings           `json:"config"`
}

type platformsSettings struct {
	policyinput.Exemptions

	Required []string `json:"required"`
}

func Platforms(cfg configmise.Platforms, exempt policyinput.Exemptions) check.Check {
	return check.New("platforms", "mise.lockfile.platforms", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return platformsInput{Configs: configs, LockfileEntries: lockfiles, Config: platformsSettings{Exemptions: exempt, Required: policyinput.List(cfg.Required)}}, nil
	}).WithNeeds(need.Configs, need.Lockfiles)
}
