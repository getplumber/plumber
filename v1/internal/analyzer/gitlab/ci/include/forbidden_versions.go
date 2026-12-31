package include

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configci "github.com/getplumber/plumber/v1/internal/config/gitlab/ci"
)

type forbiddenVersionsInput struct {
	Includes      []versionedInclude        `json:"includes"`
	DefaultBranch string                    `json:"default_branch"`
	Config        forbiddenVersionsSettings `json:"config"`
}

type forbiddenVersionsSettings struct {
	ForbiddenVersions               []string `json:"forbidden_versions"`
	DefaultBranchIsForbiddenVersion bool     `json:"default_branch_is_forbidden_version"`
}

func ForbiddenVersions(cfg configci.ForbiddenVersions) check.Check {
	ck := check.New("forbidden_versions", "gitlab.ci.include.forbidden_versions", cfg, func(doc *document.Document) (any, error) {
		return forbiddenVersionsOf(doc, cfg), nil
	}).WithNeeds(need.WithPaths(need.Pipeline, check.Optional(need.Project), check.Optional(need.Registry))...)
	if cfg.DefaultBranchIsForbiddenVersion {
		ck = ck.WarnsOffline("the default branch isn't known without "+document.DefaultBranchVariable+", so default_branch_is_forbidden_version adds no version", document.DefaultBranchVariable)
	}
	return ck
}

func forbiddenVersionsOf(doc *document.Document, cfg configci.ForbiddenVersions) forbiddenVersionsInput {
	branch := ""
	if doc.Project != nil {
		branch = doc.Project.DefaultBranch
	}
	return forbiddenVersionsInput{
		Includes:      versionedOf(doc),
		DefaultBranch: branch,
		Config: forbiddenVersionsSettings{
			ForbiddenVersions:               append([]string{}, cfg.ForbiddenVersions...),
			DefaultBranchIsForbiddenVersion: cfg.DefaultBranchIsForbiddenVersion,
		},
	}
}
