// Package cache prepares what the checks of gitlab.ci.cache decide on.
package cache

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type unprotectedCachesInput struct {
	Jobs []cacheJob `json:"jobs"`
}

type cacheJob struct {
	Name   string           `json:"name"`
	Caches []document.Cache `json:"caches"`
}

func UnprotectedCaches(cfg configci.UnprotectedCaches) check.Check {
	return check.New("unprotected_caches", "gitlab.ci.cache.unprotected_caches", cfg, func(doc *document.Document) (any, error) {
		in := unprotectedCachesInput{Jobs: []cacheJob{}}
		for _, job := range doc.CI.Jobs {
			if caches := document.CachesOf(job); len(caches) > 0 {
				in.Jobs = append(in.Jobs, cacheJob{Name: job.Name, Caches: caches})
			}
		}
		return in, nil
	}).WithNeeds(need.Pipeline, check.Optional(need.SettingsVariables))
}
