package attack

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/capability"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

var variableChecks = []string{"project.variables.protected"}

type untrustedCodeInput struct {
	Code        string                   `json:"code"`
	Unprotected []string                 `json:"unprotected"`
	Jobs        []scriptJob              `json:"jobs"`
	Workflow    []rule                   `json:"workflow"`
	Variables   []model.SettingsVariable `json:"variables"`
}

type scriptJob struct {
	job

	Scripts []script `json:"scripts"`
}

type script struct {
	Commands []string `json:"commands"`
	Parsed   bool     `json:"parsed"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
}

func untrustedCode(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	in := untrustedCodeInput{Variables: doc.Variables}
	for _, f := range findings {
		if f.Links(variableChecks) {
			in.Code, in.Unprotected = f.Code, append(in.Unprotected, f.Refs...)
		}
	}
	if len(in.Unprotected) == 0 {
		return nil, nil
	}
	in.Jobs, in.Workflow = scriptJobs(doc.CI.Jobs), rules(doc.CI.Workflow.Rules)
	return policy.Paths(ctx, "gitlab.attack.untrusted_code", in)
}

func scriptJobs(jobs []model.Job) []scriptJob {
	out := []scriptJob{}
	for _, j := range jobs {
		scripts := []script{}
		for _, s := range j.Plumber.Scripts {
			commands, parsed := capability.Calls(s.Text)
			scripts = append(scripts, script{Commands: append([]string{}, commands...), Parsed: parsed, File: s.File, Line: s.Line})
		}
		out = append(out, scriptJob{job: jobOf(j), Scripts: scripts})
	}
	return out
}
