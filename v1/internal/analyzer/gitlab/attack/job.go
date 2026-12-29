package attack

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/expression"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
)

type link struct {
	Code string   `json:"code"`
	File string   `json:"file"`
	Line int      `json:"line"`
	Refs []string `json:"refs"`
}

type job struct {
	Name        string   `json:"name"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Rules       []rule   `json:"rules"`
	Only        []string `json:"only"`
	Except      []string `json:"except"`
	Environment string   `json:"environment"`
}

type rule struct {
	model.Rule

	File    string `json:"file"`
	Line    int    `json:"line"`
	Starts  string `json:"starts"`
	Outside string `json:"outside"`
	Partial bool   `json:"partial"`
}

var starts = map[expression.Truth]string{expression.True: "yes", expression.Unknown: "maybe", expression.False: "no"}

func linkOf(f finding.Finding) link {
	return link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs}
}

func jobsByName(doc *document.Document) map[string]model.Job {
	jobs := map[string]model.Job{}
	for _, job := range doc.CI.Jobs {
		jobs[job.Name] = job
	}
	return jobs
}

func jobOf(j model.Job) job {
	return job{Name: j.Name, File: j.Plumber.File, Line: j.Plumber.Line, Rules: rules(j.Rules), Only: append([]string{}, j.Only...), Except: append([]string{}, j.Except...), Environment: j.Environment}
}

func rules(from []model.Rule) []rule {
	out := []rule{}
	for _, r := range from {
		out = append(out, rule{Rule: r, File: r.Plumber.File, Line: r.Plumber.Line, Starts: starts[expression.InMergeRequest(r.If)], Outside: starts[expression.OutsideMergeRequest(r.If)], Partial: r.Plumber.Partial})
	}
	return out
}
