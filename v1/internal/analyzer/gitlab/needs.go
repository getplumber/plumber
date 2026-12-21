package gitlab

import (
	"context"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var (
	pipeline  = check.Need{Name: "pipeline", Offline: true}
	variables = check.Need{Name: "variables"}
	project   = check.Need{Name: "project"}
)

type fetched struct {
	pipeline  *model.Pipeline
	variables map[string]model.Variable
	project   *model.Project
}

func (r *reader) needs(f *fetched) map[string]analyzer.Read {
	return map[string]analyzer.Read{
		pipeline.Name: func(ctx context.Context) error {
			f.pipeline = r.readPipeline(ctx)
			return nil
		},
		variables.Name: func(ctx context.Context) error {
			f.variables = r.variables(ctx)
			return nil
		},
		project.Name: func(context.Context) error {
			f.project = new(r.describe())
			return nil
		},
	}
}

func (f *fetched) document(in analyzer.Input, name string) (*Document, error) {
	doc, err := read(in, name, f.pipeline, f.variables)
	if err != nil {
		return nil, err
	}
	doc.Project = f.project
	return doc, nil
}
