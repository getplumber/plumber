package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configproject "github.com/getplumber/plumber/v1/internal/config/gitlab/project"
)

type mergeSettingsInput struct {
	Settings *model.MergeSettings        `json:"settings"`
	Config   configproject.MergeSettings `json:"config"`
}

func MergeSettings(cfg configproject.MergeSettings) check.Check {
	return check.New("merge_settings", "gitlab.project.merge_request.merge_settings", cfg, func(doc *document.Document) (any, error) {
		return mergeSettingsInput{Settings: doc.MergeSettings, Config: cfg}, nil
	}).WithNeeds(need.MergeSettings)
}
