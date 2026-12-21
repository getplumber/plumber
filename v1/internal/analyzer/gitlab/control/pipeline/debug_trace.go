package pipeline

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type debugTraceInput struct {
	Variables []writtenVariable  `json:"variables"`
	Config    debugTraceSettings `json:"config"`
}

type debugTraceSettings struct {
	ForbiddenVariables []string `json:"forbidden_variables"`
}

func DebugTrace(cfg configgitlab.DebugTrace) check.Check {
	return check.New("debug_trace", "gitlab.pipeline.debug_trace", cfg, func(doc *document.Document) (any, error) {
		return debugTraceOf(doc, cfg), nil
	}).Reads(need.Pipeline, check.Optional(need.Variables))
}

func debugTraceOf(doc *document.Document, cfg configgitlab.DebugTrace) debugTraceInput {
	forbidden := make([]string, 0, len(cfg.ForbiddenVariables))
	for _, name := range cfg.ForbiddenVariables {
		forbidden = append(forbidden, strings.ToUpper(name))
	}
	return debugTraceInput{Variables: writtenVariables(doc.CI), Config: debugTraceSettings{ForbiddenVariables: forbidden}}
}
