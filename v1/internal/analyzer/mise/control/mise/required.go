package mise

import (
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type requiredInput struct {
	Configs []string         `json:"configs"`
	Config  requiredSettings `json:"config"`
}

type requiredSettings struct {
	ExemptPaths []string `json:"exempt_paths"`
}

func Required(cfg *configmise.Mise) check.Check {
	return check.New("required", "mise.mise.required", control.Toggle{Enabled: cfg.Required}, func(doc *document.Document) (any, error) {
		configs := make([]string, 0, len(doc.Configs)+len(doc.Unread))
		for _, c := range doc.Configs {
			configs = append(configs, c.Path)
		}
		for _, f := range doc.Unread {
			configs = append(configs, f.Path)
		}
		slices.Sort(configs)
		configs = slices.Compact(configs)
		return requiredInput{
			Configs: configs,
			Config:  requiredSettings{ExemptPaths: append([]string{}, cfg.ExemptPaths...)},
		}, nil
	}).Reads(need.Configs)
}
