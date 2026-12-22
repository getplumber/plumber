package mergerequest

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

type mergeSettingsInput struct {
	Settings *model.MergeSettings       `json:"settings"`
	Config   configgitlab.MergeSettings `json:"config"`
}

func MergeSettings(cfg configgitlab.MergeSettings) check.Check {
	return check.New("merge_settings", "gitlab.merge_request.merge_settings", cfg, func(doc *document.Document) (any, error) {
		return mergeSettingsInput{Settings: doc.MergeSettings, Config: cfg}, nil
	}).Reads(need.MergeSettings)
}
