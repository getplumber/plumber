package ci

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Script struct {
	setting.Toggle

	UnsafeVariableExpansion UnsafeVariableExpansion `json:"unsafe_variable_expansion"`
	UnverifiedScripts       UnverifiedScripts       `json:"unverified_scripts"`
}

type UnsafeVariableExpansion struct {
	setting.Toggle

	DangerousVariables []string `json:"dangerous_variables,omitzero"`

	AllowedPatterns []string `json:"allowed_patterns,omitzero"`
}

type UnverifiedScripts struct {
	setting.Toggle

	TrustedURLs []string `json:"trusted_urls,omitzero"`
}

func defaultScript() Script {
	return Script{
		Enabled: true,
		UnsafeVariableExpansion: UnsafeVariableExpansion{
			Enabled: true,
			DangerousVariables: []string{
				"CI_MERGE_REQUEST_TITLE",
				"CI_MERGE_REQUEST_DESCRIPTION",
				"CI_COMMIT_MESSAGE",
				"CI_COMMIT_TITLE",
				"CI_COMMIT_TAG_MESSAGE",
				"CI_COMMIT_REF_NAME",
				"CI_COMMIT_REF_SLUG",
				"CI_COMMIT_BRANCH",
				"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
				"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
			},
			AllowedPatterns: []string{},
		},
		UnverifiedScripts: UnverifiedScripts{
			Enabled:     true,
			TrustedURLs: []string{},
		},
	}
}
