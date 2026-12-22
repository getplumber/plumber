package gitlab

import (
	"context"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
)

type fetched struct {
	pipeline  *model.Pipeline
	variables map[string]model.Variable
	settings  []model.SettingsVariable
	project   *model.Project
}

func (r *reader) needs(f *fetched) map[string]need.Read {
	var once, listed sync.Once
	pipeline := func(ctx context.Context) {
		once.Do(func() { f.pipeline = r.readPipeline(ctx) })
	}
	var project []*gitlab.ProjectVariable
	var projectErr error
	listProject := func(ctx context.Context) []*gitlab.ProjectVariable {
		listed.Do(func() { project, projectErr = r.projectVariables(ctx) })
		return project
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
			f.variables = r.variables(ctx, func() []*gitlab.ProjectVariable { return listProject(ctx) })
			return nil
		},
		need.SettingsVariables.Name: func(ctx context.Context) error {
			list := listProject(ctx)
			if projectErr != nil {
				return projectErr
			}
			f.settings = settingsVariables(list)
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
	if f.pipeline == nil {
		return &document.Document{CI: &model.Config{}, Project: f.project, Variables: f.settings}, nil
	}
	doc, err := read(in, name, f.pipeline, f.variables)
	if err != nil {
		return nil, err
	}
	doc.Project = f.project
	doc.Variables = f.settings
	return doc, nil
}
