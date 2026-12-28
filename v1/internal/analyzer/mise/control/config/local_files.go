package config

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type localFilesInput struct {
	LocalConfigs []string         `json:"local_configs"`
	Config       shape.Exemptions `json:"config"`
}

func LocalFiles(cfg control.Toggle, exempt shape.Exemptions) check.Check {
	return check.New("local_files", "mise.config.local_files", cfg, func(doc *document.Document) (any, error) {
		return localFilesInput{LocalConfigs: shape.List(doc.LocalConfigs), Config: exempt}, nil
	}).Reads(need.Configs)
}
