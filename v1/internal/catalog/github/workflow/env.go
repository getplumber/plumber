package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func env() catalog.Control {
	return catalog.Control{
		Name:        "workflow.env",
		Description: "The environment variables the workflows set.",
		Issues:      catalog.DebugTraceIssues("GH-WORKFLOW-ENV-1"),
	}
}
