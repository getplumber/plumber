package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Sources struct {
	setting.Toggle

	Tools Trust `json:"tools"`

	Registries Trust `json:"registries"`

	Replacements Trust `json:"replacements"`

	Options Trust `json:"options"`
}

type Trust struct {
	setting.Toggle

	Trusted []string `json:"trusted"`
}

func defaultSources() Sources {
	return Sources{
		Enabled:      true,
		Tools:        Trust{Trusted: []string{}},
		Registries:   Trust{Trusted: []string{}},
		Replacements: Trust{Trusted: []string{}},
		Options:      Trust{Trusted: []string{}},
	}
}
