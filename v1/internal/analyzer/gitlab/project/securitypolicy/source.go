// Package securitypolicy prepares what the checks of gitlab.project.security_policy decide on.
package securitypolicy

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type securityPolicySourceInput struct {
	Project model.PolicyProject                `json:"project"`
	Config  configproject.SecurityPolicySource `json:"config"`
}

func Source(cfg configproject.SecurityPolicySource) check.Check {
	return check.New("source", "gitlab.project.security_policy.source", cfg, func(doc *document.Document) (any, error) {
		return securityPolicySourceInput{Project: doc.PolicyProject, Config: cfg}, nil
	}).WithNeeds(need.PolicyProject)
}
