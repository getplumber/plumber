package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type Cache struct {
	control.Toggle

	UnprotectedCaches UnprotectedCaches `json:"unprotected_caches"`
}

type UnprotectedCaches struct {
	control.Toggle
}

func defaultCache() Cache {
	return Cache{Enabled: true, UnprotectedCaches: UnprotectedCaches{Enabled: true}}
}

func cache() control.Control {
	return control.Control{
		Name:        "ci.cache",
		Description: "The caches the jobs restore.",
		Issues: []control.Issue{
			{
				Code:        "GL-CI-CACHE-1",
				Setting:     "unprotected_caches",
				Severity:    control.SeverityHigh,
				Title:       "Job restores an unprotected cache",
				Fix:         "remove unprotect: true from the cache",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE653,
				Description: "A job restores a cache with `unprotect: true`. GitLab keeps the caches of protected branches apart from the others, and this option removes the separation for the job. Anyone who can run a pipeline on an unprotected branch or a merge request can then change the files that the job restores on a protected branch, and run code next to its secrets.",
				Remediation: "Remove `unprotect: true` from the cache of the jobs that run on protected branches or tags. The first pipeline builds the cache again.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPoisonedCache,
			},
		},
	}
}
