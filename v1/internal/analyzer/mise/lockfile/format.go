package lockfile

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/internal/config/mise"
)

type formatInput struct {
	Configs         []policyinput.Pairing `json:"configs"`
	LockfileFormats map[string]fileFormat `json:"lockfile_formats"`
	Config          formatSettings        `json:"config"`
}

type fileFormat struct {
	Version int64 `json:"version"`
	Line    int   `json:"line"`
}

type formatSettings struct {
	policyinput.Exemptions

	MinimumVersion int `json:"minimum_version"`
}

func Format(cfg configmise.Format, exempt policyinput.Exemptions) check.Check {
	return check.New("format", "mise.lockfile.format", cfg, func(doc *document.Document) (any, error) {
		input := formatInput{
			Configs: []policyinput.Pairing{}, LockfileFormats: map[string]fileFormat{},
			Config: formatSettings{Exemptions: exempt, MinimumVersion: cfg.MinimumVersion},
		}
		for path, l := range doc.Lockfiles {
			input.LockfileFormats[path] = fileFormat{Version: l.LockfileVersion, Line: l.Plumber.LockfileVersionLine}
		}
		for c := range doc.ReadConfigs() {
			input.Configs = append(input.Configs, policyinput.Pair(c))
		}
		return input, nil
	}).WithNeeds(need.Configs, need.Lockfiles)
}
