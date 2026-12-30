// Package variables prepares what the checks of gitlab.ci.variables decide on.
package variables

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	"github.com/getplumber/plumber/v1/internal/config/setting"
)

type debugTraceInput struct {
	Variables []document.WrittenVariable `json:"variables"`
	Config    debugTraceSettings         `json:"config"`
}

type debugTraceSettings struct {
	ForbiddenVariables []string `json:"forbidden_variables"`
}

func DebugTrace(cfg setting.DebugTrace) check.Check {
	return check.New("debug_trace", "gitlab.ci.variables.debug_trace", cfg, func(doc *document.Document) (any, error) {
		return debugTraceOf(doc, cfg), nil
	}).WithNeeds(need.Pipeline)
}

func debugTraceOf(doc *document.Document, cfg setting.DebugTrace) debugTraceInput {
	forbidden := make([]string, 0, len(cfg.ForbiddenVariables))
	for _, name := range cfg.ForbiddenVariables {
		forbidden = append(forbidden, strings.ToUpper(name))
	}
	return debugTraceInput{Variables: document.WrittenVariables(doc.CI), Config: debugTraceSettings{ForbiddenVariables: forbidden}}
}
