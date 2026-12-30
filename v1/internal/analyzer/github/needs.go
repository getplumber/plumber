package github

import (
	"context"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgithub "github.com/getplumber/plumber/v1/internal/config/github"
	configrepository "github.com/getplumber/plumber/v1/internal/config/github/repository"
)

type protectionReader interface {
	branches(ctx context.Context) (string, []model.Branch, error)
	rulesets(ctx context.Context) ([]model.Ruleset, error)
	tags(ctx context.Context) ([]string, error)
}

func needs(ctx context.Context, in analyzer.Input, doc *document.Document, controls []check.Control, s *configgithub.Github) map[string]analyzer.NeedReader {
	var once sync.Once
	var err error
	imports := func(ctx context.Context) error {
		once.Do(func() { err = newImporter(in, doc, controls).run(ctx) })
		return err
	}
	settings := protectionSettings(ctx, in, s.Repository.Protection)
	return map[string]analyzer.NeedReader{
		need.Imports.Name:      imports,
		need.Repositories.Name: imports,
		need.Revisions.Name:    imports,
		need.Advisories.Name:   imports,
		need.Sources.Name:      imports,
		need.Lockfile.Name: func(context.Context) (err error) {
			doc.Lockfile, err = readLockfile(in.Files)
			return err
		},
		need.Branches.Name: func(ctx context.Context) (err error) {
			doc.DefaultBranch, doc.Branches, err = settings.branches(ctx)
			return err
		},
		need.Rulesets.Name: func(ctx context.Context) (err error) {
			doc.Rulesets, err = settings.rulesets(ctx)
			return err
		},
		need.Environments.Name: func(ctx context.Context) (err error) {
			doc.Environments, err = environments(ctx, in, doc)
			return err
		},
		need.WorkflowStates.Name: func(ctx context.Context) (err error) {
			doc.WorkflowStates, err = workflowStates(ctx, in, doc)
			return err
		},
		need.Tags.Name: func(ctx context.Context) (err error) {
			doc.Tags, err = settings.tags(ctx)
			return err
		},
	}
}

func protectionSettings(ctx context.Context, in analyzer.Input, cfg configrepository.Protection) protectionReader {
	r := newSettings(in, cfg)
	if in.Offline() {
		return r
	}
	if s, err := session(ctx, in); err == nil && s.Anonymous {
		return newPublicSettings(ctx, s, r, cfg.Branches)
	}
	return r
}
