package include

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type outdatedInput struct {
	Includes []versionedInclude `json:"includes"`
	Config   outdatedSettings   `json:"config"`
}

type outdatedSettings struct {
	ForbiddenVersions []string `json:"forbidden_versions"`
}

func Outdated(cfg configci.OutdatedIncludes, forbidden configci.ForbiddenVersions) check.Check {
	return check.New("outdated", "gitlab.ci.include.outdated", cfg, func(doc *document.Document) (any, error) {
		return outdatedInput{
			Includes: versionedOf(doc),
			Config:   outdatedSettings{ForbiddenVersions: append([]string{}, forbidden.ForbiddenVersions...)},
		}, nil
	}).WithNeeds(need.Pipeline, need.IncludeVersions)
}
