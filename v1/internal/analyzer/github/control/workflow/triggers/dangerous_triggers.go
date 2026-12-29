package triggers

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

type dangerousTriggersInput struct {
	Checkouts []checkout        `json:"checkouts"`
	Workflows []upstreamTrigger `json:"workflows"`
}

type upstreamTrigger struct {
	Name   string   `json:"name"`
	Path   string   `json:"path"`
	Events []string `json:"events"`
}

func DangerousTriggers(cfg configworkflow.DangerousTriggers) check.Check {
	return check.New("dangerous_triggers", "github.workflow.triggers.dangerous_triggers", cfg, func(doc *document.Document) (any, error) {
		return dangerousTriggersInput{Checkouts: checkoutsOf(doc), Workflows: upstreams(doc)}, nil
	}).Reads(need.WithPaths(need.Workflows, need.Imports)...)
}

func upstreams(doc *document.Document) []upstreamTrigger {
	out := []upstreamTrigger{}
	for _, w := range doc.Workflows {
		out = append(out, upstreamTrigger{Name: w.Name, Path: w.Plumber.Path, Events: w.On.Events()})
	}
	return out
}
