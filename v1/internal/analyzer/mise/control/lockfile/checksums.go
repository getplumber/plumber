package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type checksumsInput struct {
	Configs   []installingConfig          `json:"configs"`
	Lockfiles map[string]map[string]entry `json:"lockfiles"`
	Config    shape.Exemptions            `json:"config"`
}

func Checksums(cfg control.Toggle, exempt shape.Exemptions) check.Check {
	return check.New("checksums", "mise.lockfile.checksums", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return checksumsInput{Configs: configs, Lockfiles: lockfiles, Config: exempt}, nil
	}).Reads(need.Configs, need.Lockfiles)
}
