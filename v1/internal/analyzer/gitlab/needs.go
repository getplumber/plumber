package gitlab

import (
	"context"
	"errors"
	"io/fs"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/analyzer/shared/refpattern"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/internal/config/gitlab"
)

type fetched struct {
	pipeline  *model.Pipeline
	variables map[string]model.Variable
	settings  []model.SettingsVariable
	project   *model.Project
	rules     []model.BranchRule
	branches  []string
	tagRules  []model.TagRule
	tags      []string

	approvalRules    []model.ApprovalRule
	approvalSettings *model.ApprovalSettings
	mergeSettings    *model.MergeSettings
	cacheSettings    *model.CacheSettings
	members          model.MemberCounts
	policyProject    model.PolicyProject
}

func (r *reader) needs(f *fetched, s *configgitlab.Gitlab) map[string]analyzer.NeedReader {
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
	readers := map[string]analyzer.NeedReader{
		need.Pipeline.Name: func(ctx context.Context) error {
			pipeline(ctx)
			return nil
		},
		need.IncludeRefs.Name: func(ctx context.Context) error {
			pipeline(ctx)
			if err := f.unresolved(); err != nil {
				return err
			}
			r.collisions(ctx, f.pipeline.Includes)
			return nil
		},
		need.IncludeVersions.Name: func(ctx context.Context) error {
			pipeline(ctx)
			if err := f.unresolved(); err != nil {
				return err
			}
			r.latestVersions(ctx, f.pipeline.Includes)
			return nil
		},
		need.Includes.Name: func(ctx context.Context) error {
			pipeline(ctx)
			return f.unresolved()
		},
		need.VariableValues.Name: func(ctx context.Context) error {
			f.variables = r.variables(ctx, func() []*gitlab.ProjectVariable { return listProject(ctx) })
			return nil
		},
		need.VariableSettings.Name: func(ctx context.Context) error {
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
		need.Registry.Name: func(context.Context) error {
			r.noteRegistry()
			return nil
		},
		need.ProtectedBranches.Name: func(ctx context.Context) (err error) {
			f.rules, err = r.protectedBranches(ctx)
			return err
		},
		need.Branches.Name: func(ctx context.Context) (err error) {
			f.branches, err = r.branches(ctx, s.Project.Protection.Branches.NamePatterns)
			return err
		},
		need.ProtectedTags.Name: func(ctx context.Context) (err error) {
			f.tagRules, err = r.protectedTags(ctx)
			return err
		},
		need.Tags.Name: func(ctx context.Context) (err error) {
			f.tags, err = r.tags(ctx, refpattern.TagPatterns(s.Project.Protection.Tags.NamePatterns))
			return err
		},
		need.ApprovalRules.Name: func(ctx context.Context) (err error) {
			f.approvalRules, err = r.approvalRules(ctx)
			return err
		},
		need.ApprovalSettings.Name: func(ctx context.Context) (err error) {
			f.approvalSettings, err = r.approvalSettings(ctx)
			return err
		},
		need.MergeSettings.Name: func(context.Context) (err error) {
			f.mergeSettings, err = r.mergeSettings()
			return err
		},
		need.CacheSettings.Name: func(context.Context) (err error) {
			f.cacheSettings, err = r.cacheSettings()
			return err
		},
		need.Members.Name: func(ctx context.Context) (err error) {
			f.members, err = r.members(ctx)
			return err
		},
		need.PolicyProject.Name: func(ctx context.Context) (err error) {
			f.policyProject, err = r.policyProject(ctx)
			return err
		},
		need.Scripts.Name: func(ctx context.Context) error {
			pipeline(ctx)
			return nil
		},
	}
	if r.s.Anonymous {
		refuseMemberSettings(readers)
	}
	return readers
}

func (f *fetched) unresolved() error {
	p := f.pipeline
	if p.LintError == nil || errors.Is(p.LintError, errInvalidPipeline) {
		return nil
	}
	_, unread, err := Load(p.Files, p.ConfigPath)
	if _, missing := fs.ReadFile(p.Files, p.ConfigPath); err != nil || missing != nil || unread.missing+len(unread.failed) > 0 {
		return p.LintError
	}
	return nil
}

func refuseMemberSettings(readers map[string]analyzer.NeedReader) {
	for _, n := range []check.Need{need.ProtectedTags, need.ApprovalRules, need.ApprovalSettings, need.MergeSettings, need.CacheSettings, need.Members} {
		readers[n.Name] = func(context.Context) error { return errNoToken }
	}
}

func (f *fetched) document(in analyzer.Input, name string) (*document.Document, error) {
	if f.pipeline == nil {
		return f.settle(&document.Document{CI: &model.Config{}}), nil
	}
	doc, err := read(in, name, f.pipeline, f.variables)
	if err != nil {
		return nil, err
	}
	return f.settle(doc), nil
}

func (f *fetched) settle(doc *document.Document) *document.Document {
	doc.Project, doc.Variables = f.project, f.settings
	doc.BranchRules, doc.Branches, doc.TagRules, doc.Tags = f.rules, f.branches, f.tagRules, f.tags
	doc.ApprovalRules, doc.ApprovalSettings, doc.MergeSettings = f.approvalRules, f.approvalSettings, f.mergeSettings
	doc.CacheSettings, doc.Members, doc.PolicyProject = f.cacheSettings, f.members, f.policyProject
	return doc
}
