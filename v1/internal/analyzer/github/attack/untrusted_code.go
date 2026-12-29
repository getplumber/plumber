package attack

import (
	"context"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

const allowUnsafe = "allow-unsafe-pr-checkout"

var checkoutChecks = []string{"workflow.triggers.dangerous_triggers", "workflow.triggers.untrusted_checkout"}

type untrustedCodeInput struct {
	Repository string        `json:"repository"`
	Jobs       []checkoutJob `json:"jobs"`
	Restorers  []restorer    `json:"restorers"`
}

type checkoutJob struct {
	job

	Checkout checkout `json:"checkout"`
	Next     []step   `json:"next"`
}

type checkout struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Allows     string `json:"allows"`
	Read       bool   `json:"read"`
	Refuses    bool   `json:"refuses"`
}

type step struct {
	Uses       string            `json:"uses"`
	Inputs     map[string]string `json:"inputs"`
	Commands   []string          `json:"commands"`
	Parsed     bool              `json:"parsed"`
	File       string            `json:"file"`
	Line       int               `json:"line"`
	Conditions []condition       `json:"conditions"`
}

func untrustedCode(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := untrustedCodeInput{Repository: doc.Repository}
	jobs := jobsWith(doc, findings, checkoutChecks)
	in.Jobs, in.Restorers = checkoutJobs(doc, jobs), restorers(doc, jobs)
	if len(in.Jobs) == 0 {
		return nil, nil
	}
	return policy.Paths(ctx, "github.attack.untrusted_code", in)
}

func checkoutJobs(doc *document.Document, jobs []job) []checkoutJob {
	out := []checkoutJob{}
	for _, j := range jobs {
		at, next, ok := j.place.StepAt(j.Link.Line)
		if !ok {
			continue
		}
		out = append(out, checkoutJob{job: j, Checkout: checkoutOf(doc, at), Next: steps(next, j.Events)})
	}
	return out
}

func checkoutOf(doc *document.Document, s model.Step) checkout {
	with := func(name string) string {
		value, _ := model.Lookup(s.With, name)
		return value.Value
	}
	c := checkout{Repository: with("repository"), Path: with("path"), Allows: with(allowUnsafe)}
	if ref, ok := model.ActionReference(s.Uses, model.Reference{}); ok {
		if a := doc.Action(ref); a != nil {
			_, c.Refuses = a.Inputs[allowUnsafe]
			c.Read = true
		}
	}
	return c
}

func steps(next []document.PlacedStep, events []event) []step {
	out := []step{}
	for _, s := range next {
		commands, parsed := capability.Calls(expression.AsVariable(s.Run.Value))
		out = append(out, step{
			Uses: s.Uses, Inputs: inputsOf(s.Step), Commands: append([]string{}, commands...), Parsed: parsed,
			File: s.File, Line: s.Plumber.Line, Conditions: conditions(model.Conditions(s.If), events),
		})
	}
	return out
}

func inputsOf(s model.Step) map[string]string {
	out := map[string]string{}
	for name, value := range s.With {
		out[strings.ToLower(name)] = value.Value
	}
	return out
}
