package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Lockfile struct {
	control.Toggle

	RequireChecksums bool `json:"require_checksums"`

	RequireProvenance []string `json:"require_provenance,omitzero"`

	TrustedProvenance *[]string `json:"trusted_provenance,omitzero"`

	RequiredPlatforms []string `json:"required_platforms,omitzero"`

	MinimumLockfileVersion *int `json:"minimum_lockfile_version,omitzero"`
}

func defaultLockfile() Lockfile {
	return Lockfile{
		Toggle:           control.Toggle{Enabled: true},
		RequireChecksums: true,
	}
}
