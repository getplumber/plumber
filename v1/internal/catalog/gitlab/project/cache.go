package project

import "github.com/getplumber/plumber/v1/internal/catalog"

func cache() catalog.Control {
	return catalog.Control{
		Name:        "project.cache",
		Description: "The cache settings of the project.",
		Issues: []catalog.Issue{
			{
				Code:        "GL-PROJECT-CACHE-1",
				Setting:     "separate_caches",
				Severity:    catalog.SeverityHigh,
				Title:       "Protected branches share their caches",
				Fix:         "turn on separate caches for protected branches in Settings > CI/CD > General pipelines",
				OWASP:       catalog.OWASPPoisonedPipeline,
				CWE:         catalog.CWE653,
				Description: "The project does not keep separate caches for protected branches. Anyone who can run a pipeline on an unprotected branch or a merge request can change the files that a protected branch restores, such as in a release job, and run code next to its secrets.",
				Remediation: "Turn on \"Use separate caches for protected branches\" in Settings > CI/CD > General pipelines.",
				Role:        catalog.RoleEntry,
				EntryKind:   catalog.EntryPoisonedCache,
			},
		},
	}
}
