// Package cache prepares what the checks of gitlab.project.cache decide on.
package cache

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type separateCachesInput struct {
	Settings *model.CacheSettings `json:"settings"`
}

func SeparateCaches(cfg configproject.SeparateCaches) check.Check {
	return check.New("separate_caches", "gitlab.project.cache.separate_caches", cfg, func(doc *document.Document) (any, error) {
		return separateCachesInput{Settings: doc.CacheSettings}, nil
	}).WithNeeds(need.CacheSettings, check.Optional(need.Pipeline), check.Optional(need.SettingsVariables))
}
