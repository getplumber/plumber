package lockfile

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/policyinput"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type committedInput struct {
	Configs       []committedConfig      `json:"configs"`
	LockfilePaths []string               `json:"lockfile_paths"`
	Config        policyinput.Exemptions `json:"config"`
}

type committedConfig struct {
	policyinput.Pairing

	Tools []declaredTool `json:"tools"`
}

type declaredTool struct {
	policyinput.Request

	Platforms []string `json:"platforms"`
}

func Committed(cfg setting.Toggle, exempt policyinput.Exemptions) check.Check {
	return check.New("committed", "mise.lockfile.committed", cfg, func(doc *document.Document) (any, error) {
		input := committedInput{Configs: []committedConfig{}, LockfilePaths: slices.AppendSeq([]string{}, maps.Keys(doc.Lockfiles)), Config: exempt}
		for c := range doc.ReadConfigs() {
			out := committedConfig{Pairing: policyinput.Pair(c), Tools: []declaredTool{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, declaredTool{Request: policyinput.RequestOf(t), Platforms: platforms(t.OS)})
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).WithNeeds(need.Configs, need.Lockfiles)
}
