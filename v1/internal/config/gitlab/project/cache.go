package project

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Cache struct {
	setting.Toggle

	SeparateCaches SeparateCaches `json:"separate_caches"`
}

type SeparateCaches struct {
	setting.Toggle
}

func defaultCache() Cache {
	return Cache{Enabled: true, SeparateCaches: SeparateCaches{Enabled: true}}
}
