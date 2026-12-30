package document

import "github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"

type Cache struct {
	Name         string   `json:"name"`
	FallbackKeys []string `json:"fallback_keys"`
	Policy       string   `json:"policy"`
	Unprotected  bool     `json:"unprotected"`
	File         string   `json:"file"`
	Line         int      `json:"line"`
}

func CachesOf(job model.Job) []Cache {
	out := []Cache{}
	for _, c := range job.Caches {
		if !c.Plumber.Stored {
			continue
		}
		cache := Cache{
			Name: c.Plumber.Name, FallbackKeys: append([]string{}, c.FallbackKeys...), Policy: c.Policy,
			File: c.Plumber.File, Line: c.Plumber.Line,
		}
		if c.Unprotect.IsTrue() {
			cache.Unprotected, cache.File, cache.Line = true, c.Unprotect.File, c.Unprotect.Line
		}
		out = append(out, cache)
	}
	return out
}
