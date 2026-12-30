package project

import "github.com/getplumber/plumber/v1/internal/config/control"

type Cache struct {
	control.Toggle

	SeparateCaches SeparateCaches `json:"separate_caches"`
}

type SeparateCaches struct {
	control.Toggle
}

func defaultCache() Cache {
	return Cache{Enabled: true, SeparateCaches: SeparateCaches{Enabled: true}}
}

func cache() control.Control {
	return control.Control{
		Name:        "project.cache",
		Description: "The cache settings of the project.",
		Issues: []control.Issue{
			{
				Code:        "GL-PROJECT-CACHE-1",
				Setting:     "separate_caches",
				Severity:    control.SeverityHigh,
				Title:       "Protected branches share their caches",
				Fix:         "turn on separate caches for protected branches in Settings > CI/CD > General pipelines",
				OWASP:       control.OWASPPoisonedPipeline,
				CWE:         control.CWE653,
				Description: "The project does not keep separate caches for protected branches. Anyone who can run a pipeline on an unprotected branch or a merge request can change the files that a protected branch restores, such as in a release job, and run code next to its secrets.",
				Remediation: "Turn on \"Use separate caches for protected branches\" in Settings > CI/CD > General pipelines.",
				Role:        control.RoleEntry,
				EntryKind:   control.EntryPoisonedCache,
			},
		},
	}
}
