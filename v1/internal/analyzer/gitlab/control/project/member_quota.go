package project

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type memberQuotaInput struct {
	Members model.MemberCounts       `json:"members"`
	Config  configgitlab.MemberQuota `json:"config"`
}

func MemberQuota(cfg configgitlab.MemberQuota) check.Check {
	ck := check.New("member_quota", "gitlab.project.member_quota", cfg, func(doc *document.Document) (any, error) {
		return memberQuotaInput{Members: doc.Members, Config: cfg}, nil
	})
	if cfg == (configgitlab.MemberQuota{Toggle: cfg.Toggle}) {
		return ck
	}
	return ck.Reads(need.Members)
}
