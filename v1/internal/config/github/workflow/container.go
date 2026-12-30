package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Container struct {
	setting.Toggle

	ForbiddenTags setting.ForbiddenTags `json:"forbidden_tags"`
}

func defaultContainer() Container {
	return Container{
		Enabled: true,
		ForbiddenTags: setting.ForbiddenTags{
			Enabled: true,
			Tags: []string{
				"latest",
				"dev",
				"development",
				"staging",
				"main",
				"master",
			},
			MustBePinnedByDigest: true,
		},
	}
}
