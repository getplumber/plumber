// Package config prepares what the checks of mise.config decide on.
package config

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type localFilesInput struct {
	LocalConfigs []string               `json:"local_configs"`
	Config       policyinput.Exemptions `json:"config"`
}

func LocalFiles(cfg setting.Toggle, exempt policyinput.Exemptions) check.Check {
	return check.New("local_files", "mise.config.local_files", cfg, func(doc *document.Document) (any, error) {
		return localFilesInput{LocalConfigs: policyinput.List(doc.LocalConfigs), Config: exempt}, nil
	}).WithNeeds(need.Configs)
}
