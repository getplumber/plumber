package project

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type securityPolicySourceInput struct {
	Project model.PolicyProject               `json:"project"`
	Config  configgitlab.SecurityPolicySource `json:"config"`
}

func SecurityPolicySource(cfg configgitlab.SecurityPolicySource) check.Check {
	return check.New("security_policy_source", "gitlab.project.security_policy_source", cfg, func(doc *document.Document) (any, error) {
		return securityPolicySourceInput{Project: doc.PolicyProject, Config: cfg}, nil
	}).Reads(need.PolicyProject)
}
