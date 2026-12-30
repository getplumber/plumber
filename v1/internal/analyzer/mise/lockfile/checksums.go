// Package lockfile prepares what the checks of mise.lockfile decide on.
package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type checksumsInput struct {
	Configs         []installingConfig          `json:"configs"`
	LockfileEntries map[string]map[string]entry `json:"lockfile_entries"`
	Config          policyinput.Exemptions      `json:"config"`
}

func Checksums(cfg setting.Toggle, exempt policyinput.Exemptions) check.Check {
	return check.New("checksums", "mise.lockfile.checksums", cfg, func(doc *document.Document) (any, error) {
		configs, lockfiles := lockedEntries(doc)
		return checksumsInput{Configs: configs, LockfileEntries: lockfiles, Config: exempt}, nil
	}).WithNeeds(need.Configs, need.Lockfiles)
}
