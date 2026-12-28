package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type platformsInput struct {
	Configs   []installingConfig          `json:"configs"`
	Lockfiles map[string]map[string]entry `json:"lockfiles"`
	Config    platformsSettings           `json:"config"`
}

type platformsSettings struct {
	shape.Exemptions

	Required []string `json:"required"`
}

func Platforms(cfg configmise.Platforms, exempt shape.Exemptions) check.Check {
	return check.New("platforms", "mise.lockfile.platforms", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return platformsInput{Configs: configs, Lockfiles: lockfiles, Config: platformsSettings{Exemptions: exempt, Required: shape.List(cfg.Required)}}, nil
	}).Reads(need.Configs, need.Lockfiles)
}
