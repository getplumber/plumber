package lockfile

import (
	"maps"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/shape"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/pkg/config/control"
)

type committedInput struct {
	Configs   []committedConfig `json:"configs"`
	Lockfiles []string          `json:"lockfiles"`
	Config    shape.Exemptions  `json:"config"`
}

type committedConfig struct {
	shape.Pairing

	Tools []declaredTool `json:"tools"`
}

type declaredTool struct {
	shape.Request

	Platforms []string `json:"platforms"`
}

func Committed(cfg control.Toggle, exempt shape.Exemptions) check.Check {
	return check.New("committed", "mise.lockfile.committed", cfg, func(doc *document.Document) (any, error) {
		input := committedInput{Configs: []committedConfig{}, Lockfiles: slices.AppendSeq([]string{}, maps.Keys(doc.Lockfiles)), Config: exempt}
		for c := range doc.ReadConfigs() {
			out := committedConfig{Pairing: shape.Pair(c), Tools: []declaredTool{}}
			for _, t := range c.Tools {
				out.Tools = append(out.Tools, declaredTool{Request: shape.RequestOf(t), Platforms: platforms(t.OS)})
			}
			input.Configs = append(input.Configs, out)
		}
		return input, nil
	}).Reads(need.Configs, need.Lockfiles)
}
