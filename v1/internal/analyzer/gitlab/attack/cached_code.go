package attack

import (
	"context"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/finding"
	"github.com/getplumber/plumber/v1/internal/policy"
)

var (
	projectCacheChecks = []string{"project.cache.separate_caches"}
	jobCacheChecks     = []string{"ci.cache.unprotected_caches"}
)

type cachedCodeInput struct {
	Jobs      []cacheJob               `json:"jobs"`
	Workflow  []rule                   `json:"workflow"`
	Variables []model.SettingsVariable `json:"variables"`
}

type cacheJob struct {
	scriptJob

	Caches []sharedCache `json:"caches"`
}

type sharedCache struct {
	document.Cache

	Link *link `json:"link,omitempty"`
}

func cachedCode(ctx context.Context, doc *document.Document, findings []finding.Finding) ([]finding.Path, error) {
	shares := func(f finding.Finding) bool { return f.Links(projectCacheChecks) || f.Links(jobCacheChecks) }
	if len(doc.Variables) == 0 || !slices.ContainsFunc(findings, shares) {
		return nil, nil
	}
	in := cachedCodeInput{Jobs: []cacheJob{}, Workflow: rules(doc.CI.Workflow.Rules), Variables: doc.Variables}
	for i, scripts := range scriptJobs(doc.CI.Jobs) {
		job := cacheJob{scriptJob: scripts, Caches: []sharedCache{}}
		for _, c := range document.CachesOf(doc.CI.Jobs[i]) {
			job.Caches = append(job.Caches, sharedCache{Cache: c, Link: sharedBy(findings, scripts.Name, c)})
		}
		in.Jobs = append(in.Jobs, job)
	}
	return policy.Paths(ctx, "gitlab.attack.cached_code", in)
}

func sharedBy(findings []finding.Finding, job string, c document.Cache) *link {
	i := slices.IndexFunc(findings, func(f finding.Finding) bool {
		return f.Links(projectCacheChecks) || c.Unprotected && f.Links(jobCacheChecks) && f.Job == job && f.File == c.File && f.Line == c.Line
	})
	if i < 0 {
		return nil
	}
	f := findings[i]
	return &link{Code: f.Code, File: f.File, Line: f.Line, Refs: f.Refs}
}
