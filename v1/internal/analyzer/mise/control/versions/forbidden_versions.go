package versions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

type forbiddenVersionsInput struct {
	Configs []requestingConfig        `json:"configs"`
	Config  forbiddenVersionsSettings `json:"config"`
}

type requestingConfig struct {
	Path  string          `json:"path"`
	Tools []shape.Request `json:"tools"`
}

type forbiddenVersionsSettings struct {
	shape.Exemptions

	Versions []string `json:"versions"`
}

func ForbiddenVersions(cfg configmise.ForbiddenVersions, exempt shape.Exemptions) check.Check {
	return check.New("forbidden_versions", "mise.versions.forbidden_versions", cfg, func(doc *document.Document) (any, error) {
		input := forbiddenVersionsInput{Configs: []requestingConfig{}, Config: forbiddenVersionsSettings{Exemptions: exempt, Versions: shape.List(cfg.Versions)}}
		for _, c := range doc.Configs {
			out := requestingConfig{Path: c.Plumber.Path, Tools: []shape.Request{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, shape.RequestOf(t))
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).Reads(need.Configs)
}
