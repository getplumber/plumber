package includes

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type outdatedInput struct {
	Includes []versionedInclude `json:"includes"`
	Config   outdatedSettings   `json:"config"`
}

type outdatedSettings struct {
	ForbiddenVersions []string `json:"forbidden_versions"`
}

func Outdated(cfg configgitlab.OutdatedIncludes, forbidden configgitlab.ForbiddenVersions) check.Check {
	return check.New("outdated", "gitlab.includes.outdated", cfg, func(doc *document.Document) (any, error) {
		return outdatedInput{
			Includes: versionedOf(doc),
			Config:   outdatedSettings{ForbiddenVersions: append([]string{}, forbidden.ForbiddenVersions...)},
		}, nil
	}).Reads(need.Pipeline, need.Versions)
}
