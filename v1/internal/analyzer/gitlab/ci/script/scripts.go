// Package script prepares what the checks of gitlab.ci.script decide on.
package script

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

type jobScript struct {
	model.Script

	Job string `json:"job"`
}

func jobScripts(ci *model.Config) []jobScript {
	out := []jobScript{}
	for _, job := range ci.Jobs {
		for _, s := range job.Plumber.Scripts {
			out = append(out, jobScript{Script: s, Job: job.Name})
		}
	}
	return out
}
