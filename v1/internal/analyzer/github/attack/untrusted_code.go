package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/stranger"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

const allowUnsafe = "allow-unsafe-pr-checkout"

var codeChecks = []string{
	"workflow.triggers.dangerous_triggers", "workflow.triggers.untrusted_checkout", "workflow.triggers.untrusted_artifacts",
}

type untrustedCodeInput struct {
	Repository string     `json:"repository"`
	Jobs       []codeJob  `json:"jobs"`
	Restorers  []restorer `json:"restorers"`
}

type codeJob struct {
	job

	Checkout checkout        `json:"checkout"`
	Step     stranger.Step   `json:"step"`
	Next     []stranger.Step `json:"next"`
}

type checkout struct {
	Repository string `json:"repository"`
	Allows     string `json:"allows"`
	Read       bool   `json:"read"`
	Refuses    bool   `json:"refuses"`
}

func untrustedCode(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := untrustedCodeInput{Repository: doc.Repository}
	jobs := jobsWith(doc, findings, codeChecks)
	in.Jobs, in.Restorers = codeJobs(doc, jobs), restorers(doc, jobs)
	if len(in.Jobs) == 0 {
		return nil, nil
	}
	return policy.Paths(ctx, "github.attack.untrusted_code", in)
}

func codeJobs(doc *document.Document, jobs []job) []codeJob {
	out := []codeJob{}
	for _, j := range jobs {
		at, next, ok := j.place.StepAt(j.Link.Line)
		if !ok {
			continue
		}
		out = append(out, codeJob{job: j, Checkout: checkoutOf(doc, at), Step: stranger.StepOf(at, j.place.File, j.Events), Next: stranger.Next(next, j.Events)})
	}
	return out
}

func checkoutOf(doc *document.Document, s model.Step) checkout {
	with := func(name string) string {
		value, _ := model.Lookup(s.With, name)
		return value.Value
	}
	c := checkout{Repository: with("repository"), Allows: with(allowUnsafe)}
	if ref, ok := model.ActionReference(s.Uses, model.Reference{}); ok {
		if a := doc.Action(ref); a != nil {
			_, c.Refuses = a.Inputs[allowUnsafe]
			c.Read = true
		}
	}
	return c
}
