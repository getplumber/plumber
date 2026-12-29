package gitlab

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

func (r *reader) cacheSettings() (*model.CacheSettings, error) {
	if r.s.Project.BuildGitStrategy == "" {
		return nil, errMissingRight
	}
	return &model.CacheSettings{SeparatedCaches: r.s.Project.CISeparatedCaches}, nil
}
