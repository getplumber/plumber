package sources

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type replacementsInput struct {
	Configs []replacingConfig    `json:"configs"`
	Config  replacementsSettings `json:"config"`
}

type replacingConfig struct {
	Path            string           `json:"path"`
	URLReplacements []urlReplacement `json:"url_replacements"`
}

type urlReplacement struct {
	From string `json:"from"`
	To   string `json:"to"`
	Line int    `json:"line"`
}

type replacementsSettings struct {
	policyinput.Exemptions

	Trusted []string `json:"trusted"`
}

func Replacements(cfg configmise.Trust, exempt policyinput.Exemptions) check.Check {
	return check.New("replacements", "mise.sources.replacements", cfg, func(doc *document.Document) (any, error) {
		input := replacementsInput{Configs: []replacingConfig{}, Config: replacementsSettings{Exemptions: exempt, Trusted: policyinput.List(cfg.Trusted)}}
		for c := range doc.ReadConfigs() {
			out := replacingConfig{Path: c.Plumber.Path, URLReplacements: []urlReplacement{}}
			for _, r := range c.Settings.URLReplacements {
				out.URLReplacements = append(out.URLReplacements, urlReplacement(r))
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).WithNeeds(need.Configs)
}
