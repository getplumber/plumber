package uses

import (
	"maps"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type requiredInput struct {
	Uses            []string          `json:"uses"`
	Unread          int               `json:"unread"`
	UnreadWorkflows int               `json:"unread_workflows"`
	Folded          map[string]string `json:"folded"`
	Config          requiredSettings  `json:"config"`
}

type requiredSettings struct {
	RequiredGroups [][]string `json:"required_groups"`
}

func RequiredActions(cfg configworkflow.RequiredActions) check.Check {
	return check.New("required_actions", "github.workflow.uses.required_actions", cfg, func(doc *document.Document) (any, error) {
		groups := cfg.Resolved()
		folded := map[string]string{}
		for _, entry := range slices.Concat(groups...) {
			folded[entry] = model.FoldName(entry)
		}
		return requiredInput{
			Uses:            usedNames(doc),
			Unread:          doc.Imports.Unread,
			UnreadWorkflows: len(doc.Unread),
			Folded:          folded,
			Config:          requiredSettings{RequiredGroups: groups},
		}, nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func usedNames(doc *document.Document) []string {
	names := map[string]bool{}
	add := func(uses string) {
		if name, _, _ := strings.Cut(uses, "@"); name != "" {
			names[model.FoldName(name)] = true
		}
	}
	for _, w := range doc.AllWorkflows() {
		for _, job := range w.Jobs {
			add(job.Uses)
		}
	}
	for _, step := range doc.AllSteps() {
		add(step.Uses)
	}
	for _, w := range doc.Imports.Workflows {
		add(w.Plumber.Reference.Name())
	}
	for _, a := range doc.Actions() {
		add(a.Plumber.Reference.Name())
	}
	return append([]string{}, slices.Sorted(maps.Keys(names))...)
}
