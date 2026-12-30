package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Cache struct {
	setting.Toggle

	UnprotectedCaches UnprotectedCaches `json:"unprotected_caches"`
}

type UnprotectedCaches struct {
	setting.Toggle
}

func defaultCache() Cache {
	return Cache{Enabled: true, UnprotectedCaches: UnprotectedCaches{Enabled: true}}
}
