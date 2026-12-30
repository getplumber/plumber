package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Include struct {
	setting.Toggle

	CollidingRefs        CollidingRefs        `json:"colliding_refs"`
	Outdated             OutdatedIncludes     `json:"outdated"`
	ForbiddenVersions    ForbiddenVersions    `json:"forbidden_versions"`
	Pinned               PinnedIncludes       `json:"pinned"`
	RequiredTemplates    RequiredTemplates    `json:"required_templates"`
	RequiredComponents   RequiredComponents   `json:"required_components"`
	AuthorizedComponents AuthorizedComponents `json:"authorized_components"`
}

type CollidingRefs struct {
	setting.Toggle
}

type OutdatedIncludes struct {
	setting.Toggle
}

type ForbiddenVersions struct {
	setting.Toggle

	ForbiddenVersions []string `json:"forbidden_versions,omitzero"`

	DefaultBranchIsForbiddenVersion bool `json:"default_branch_is_forbidden_version"`
}

type PinnedIncludes struct {
	setting.Toggle

	TrustedSources []string `json:"trusted_sources,omitzero"`

	TrustSameGroup bool `json:"trust_same_group"`
}

type RequiredTemplates struct {
	setting.Toggle
	setting.Required
}

type RequiredComponents struct {
	setting.Toggle
	setting.Required
}

type AuthorizedComponents struct {
	setting.Toggle

	TrustedComponents []string `json:"trusted_components,omitzero"`

	TrustSameGroupComponents bool `json:"trust_same_group_components"`

	TrustSameInstanceComponents bool `json:"trust_same_instance_components"`

	TrustGitLabOfficialComponents bool `json:"trust_gitlab_official_components"`
}

func defaultInclude() Include {
	return Include{
		Enabled: true,
		CollidingRefs: CollidingRefs{
			Enabled: true,
		},
		Outdated: OutdatedIncludes{
			Enabled: true,
		},
		ForbiddenVersions: ForbiddenVersions{
			Enabled: true,
			ForbiddenVersions: []string{
				"latest",
				"~latest",
				"main",
				"master",
				"HEAD",
			},
			DefaultBranchIsForbiddenVersion: true,
		},
		Pinned: PinnedIncludes{
			Enabled:        true,
			TrustedSources: []string{"gitlab.com/components/*", "gitlab.com/gitlab-org/*"},
			TrustSameGroup: true,
		},
		RequiredTemplates: RequiredTemplates{
			Required: setting.Required{RequiredGroups: [][]string{}},
		},
		RequiredComponents: RequiredComponents{
			Required: setting.Required{RequiredGroups: [][]string{}},
		},
		AuthorizedComponents: AuthorizedComponents{
			Enabled:                       true,
			TrustedComponents:             []string{"gitlab.com/getplumber/*"},
			TrustSameGroupComponents:      true,
			TrustSameInstanceComponents:   true,
			TrustGitLabOfficialComponents: true,
		},
	}
}
