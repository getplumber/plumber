package mise

import "github.com/getplumber/plumber/v1/pkg/config/control"

// Lockfile is the configuration of the check mise.lockfile: every mise
// config has a committed, up to date lockfile with checksums.
type Lockfile struct {
	control.Toggle

	// Reports a locked download that has no checksum.
	RequireChecksums bool `json:"require_checksums"`

	// Backends (globs allowed, such as aqua:*) whose locked downloads must
	// record a provenance (ISSUE-1006).
	RequireProvenance []string `json:"require_provenance,omitzero"`

	// Provenance kinds a locked download may record (ISSUE-1005). Absent means
	// the built-in list; an empty list trusts no kind.
	TrustedProvenance *[]string `json:"trusted_provenance,omitzero"`

	// Platforms (such as linux-x64) every tool that locks downloads must lock.
	RequiredPlatforms []string `json:"required_platforms,omitzero"`

	// Oldest accepted lockfile_version.
	MinimumLockfileVersion *int `json:"minimum_lockfile_version,omitzero"`
}

// defaultLockfile returns the lockfile check of the built-in default.
func defaultLockfile() Lockfile {
	return Lockfile{
		Toggle:           control.Toggle{Enabled: true},
		RequireChecksums: true,
	}
}
