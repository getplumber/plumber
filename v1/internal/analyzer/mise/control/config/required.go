package config

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type requiredInput struct {
	Configs []string         `json:"configs"`
	Config  shape.Exemptions `json:"config"`
}

func Required(cfg control.Toggle, exempt shape.Exemptions) check.Check {
	return check.New("required", "mise.config.required", cfg, func(doc *document.Document) (any, error) {
		configs := make([]string, 0, len(doc.Configs)+len(doc.UnreadFolders))
		for _, c := range doc.Configs {
			configs = append(configs, c.Plumber.Path)
		}
		return requiredInput{Configs: append(configs, doc.UnreadFolders...), Config: exempt}, nil
	}).Reads(need.Configs)
}
