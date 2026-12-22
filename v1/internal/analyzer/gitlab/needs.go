package gitlab

import (
	"context"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
)

type fetched struct {
	pipeline  *model.Pipeline
	variables map[string]model.Variable
	project   *model.Project
}

func (r *reader) needs(f *fetched) map[string]need.Read {
	var once sync.Once
	pipeline := func(ctx context.Context) {
		once.Do(func() { f.pipeline = r.readPipeline(ctx) })
	}
	return map[string]need.Read{
		need.Pipeline.Name: func(ctx context.Context) error {
			pipeline(ctx)
			return nil
		},
		need.Refs.Name: func(ctx context.Context) error {
			pipeline(ctx)
			r.collisions(ctx, f.pipeline.Includes)
			return nil
		},
		need.Versions.Name: func(ctx context.Context) error {
			pipeline(ctx)
			r.latestVersions(ctx, f.pipeline.Includes)
			return nil
		},
		need.Variables.Name: func(ctx context.Context) error {
			f.variables = r.variables(ctx)
			return nil
		},
		need.Project.Name: func(context.Context) error {
			f.project = new(r.describe())
			return nil
		},
		need.Scripts.Name: func(ctx context.Context) error {
			pipeline(ctx)
			return nil
		},
	}
}

func (f *fetched) document(in analyzer.Input, name string) (*document.Document, error) {
	doc, err := read(in, name, f.pipeline, f.variables)
	if err != nil {
		return nil, err
	}
	doc.Project = f.project
	return doc, nil
}
