// Package versions prepares what the checks of mise.versions decide on.
package versions

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type forbiddenVersionsInput struct {
	Configs []requestingConfig        `json:"configs"`
	Config  forbiddenVersionsSettings `json:"config"`
}

type requestingConfig struct {
	Path  string                `json:"path"`
	Tools []policyinput.Request `json:"tools"`
}

type forbiddenVersionsSettings struct {
	policyinput.Exemptions

	Versions []string `json:"versions"`
}

func ForbiddenVersions(cfg configmise.ForbiddenVersions, exempt policyinput.Exemptions) check.Check {
	return check.New("forbidden_versions", "mise.versions.forbidden_versions", cfg, func(doc *document.Document) (any, error) {
		input := forbiddenVersionsInput{Configs: []requestingConfig{}, Config: forbiddenVersionsSettings{Exemptions: exempt, Versions: policyinput.List(cfg.Versions)}}
		for _, c := range doc.Configs {
			out := requestingConfig{Path: c.Plumber.Path, Tools: []policyinput.Request{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, policyinput.RequestOf(t))
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).WithNeeds(need.Configs)
}
