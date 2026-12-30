package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type approvalSettingsInput struct {
	Settings *model.ApprovalSettings        `json:"settings"`
	Config   configproject.ApprovalSettings `json:"config"`
}

func ApprovalSettings(cfg configproject.ApprovalSettings) check.Check {
	return check.New("approval_settings", "gitlab.project.merge_request.approval_settings", cfg, func(doc *document.Document) (any, error) {
		return approvalSettingsInput{Settings: doc.ApprovalSettings, Config: cfg}, nil
	}).WithNeeds(need.ApprovalSettings)
}
