package gitlab

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type debugTraceInput struct {
	Variables []debugVariable    `json:"variables"`
	Config    debugTraceSettings `json:"config"`
}

type debugVariable struct {
	writtenVariable

	Key string `json:"key"`
}

type debugTraceSettings struct {
	ForbiddenVariables []string `json:"forbidden_variables"`
}

func debugTrace(cfg configgitlab.DebugTrace) check.Check {
	return check.New("debug_trace", "gitlab.pipeline.debug_trace", cfg, func(doc *Document) (any, error) {
		return debugTraceOf(doc, cfg), nil
	}).Reads(pipeline, check.Optional(variables))
}

func debugTraceOf(doc *Document, cfg configgitlab.DebugTrace) debugTraceInput {
	in := debugTraceInput{
		Variables: []debugVariable{},
		Config:    debugTraceSettings{ForbiddenVariables: upperAll(cfg.ForbiddenVariables)},
	}
	for _, v := range writtenVariables(doc.CI) {
		in.Variables = append(in.Variables, debugVariable{writtenVariable: v, Key: strings.ToUpper(v.Name)})
	}
	return in
}
