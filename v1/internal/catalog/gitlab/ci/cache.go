package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func cache() catalog.Control {
	return catalog.Control{
		Name:        "ci.cache",
		Description: "The caches the jobs restore.",
		Issues: []catalog.Issue{
			{
				Code:        "GL-CI-CACHE-1",
				Setting:     "unprotected_caches",
				Severity:    catalog.SeverityHigh,
				Title:       "Job restores an unprotected cache",
				Fix:         "remove unprotect: true from the cache",
				OWASP:       catalog.OWASPPoisonedPipeline,
				CWE:         catalog.CWE653,
				Description: "A job restores a cache with `unprotect: true`. GitLab keeps the caches of protected branches apart from the others, and this option removes the separation for the job. Anyone who can run a pipeline on an unprotected branch or a merge request can then change the files that the job restores on a protected branch, and run code next to its secrets.",
				Remediation: "Remove `unprotect: true` from the cache of the jobs that run on protected branches or tags. The first pipeline builds the cache again.",
				Role:        catalog.RoleEntry,
				EntryKind:   catalog.EntryPoisonedCache,
			},
		},
	}
}
