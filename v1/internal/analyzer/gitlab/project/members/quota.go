// Package members prepares what the checks of gitlab.project.members decide on.
package members

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type memberQuotaInput struct {
	Members model.MemberCounts        `json:"members"`
	Config  configproject.MemberQuota `json:"config"`
}

func Quota(cfg configproject.MemberQuota) check.Check {
	ck := check.New("quota", "gitlab.project.members.quota", cfg, func(doc *document.Document) (any, error) {
		return memberQuotaInput{Members: doc.Members, Config: cfg}, nil
	})
	if cfg == (configproject.MemberQuota{Toggle: cfg.Toggle}) {
		return ck
	}
	return ck.WithNeeds(need.Members)
}
