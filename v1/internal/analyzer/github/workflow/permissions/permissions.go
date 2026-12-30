// Package permissions prepares what the checks of github.workflow.permissions decide on.
package permissions

import (
	"cmp"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
)

type permissionsInput struct {
	Jobs []permissionsJob `json:"jobs"`
}

type permissionsJob struct {
	Name        string             `json:"name"`
	File        string             `json:"file"`
	Line        int                `json:"line"`
	Permissions *model.Permissions `json:"permissions"`
}

func permissionsOf(doc *document.Document) permissionsInput {
	in := permissionsInput{Jobs: []permissionsJob{}}
	for _, w := range doc.Workflows {
		for _, job := range w.Jobs {
			in.Jobs = append(in.Jobs, permissionsJob{
				Name: job.ID, File: w.Plumber.Path, Line: job.Plumber.Line, Permissions: cmp.Or(job.Permissions, w.Permissions),
			})
		}
	}
	return in
}
