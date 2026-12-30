package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func image() catalog.Control {
	return catalog.Control{
		Name:        "ci.image",
		Description: "Where the jobs' images come from and how they are referenced.",
		Issues: append([]catalog.Issue{{
			Code:        "GL-CI-IMAGE-1",
			OldCode:     "ISSUE-101",
			Setting:     "authorized_sources",
			Severity:    catalog.SeverityHigh,
			Convention:  true,
			Title:       "Untrusted image source",
			Fix:         "use an image from a trusted registry, or add this one to trusted_urls",
			OWASP:       catalog.OWASPDependencyChain,
			CWE:         catalog.CWE829,
			Description: "A container image is pulled from a registry that is not listed in the authorized sources. Using untrusted registries increases supply chain attack risk.",
			Remediation: "Use images from an authorized registry configured in .plumber.yaml under gitlab.ci.image.authorized_sources.trusted_urls, or add the registry to the authorized list.",
			Role:        catalog.RoleHygiene,
		}}, catalog.ForbiddenTagsIssues("GL-CI-IMAGE-2", "GL-CI-IMAGE-3")...),
	}
}
