package config

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type requiredInput struct {
	Configs []string               `json:"configs"`
	Config  policyinput.Exemptions `json:"config"`
}

func Required(cfg setting.Toggle, exempt policyinput.Exemptions) check.Check {
	return check.New("required", "mise.config.required", cfg, func(doc *document.Document) (any, error) {
		configs := make([]string, 0, len(doc.Configs)+len(doc.UnreadFolders))
		for _, c := range doc.Configs {
			configs = append(configs, c.Plumber.Path)
		}
		return requiredInput{Configs: append(configs, doc.UnreadFolders...), Config: exempt}, nil
	}).WithNeeds(need.Configs)
}
