package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Lockfile struct {
	setting.Toggle

	Committed setting.Toggle `json:"committed"`

	LockedTools setting.Toggle `json:"locked_tools"`

	Checksums setting.Toggle `json:"checksums"`

	Provenance Provenance `json:"provenance"`

	Platforms Platforms `json:"platforms"`

	Format Format `json:"format"`
}

type Provenance struct {
	setting.Toggle

	Required []string `json:"required"`

	Trusted []string `json:"trusted"`
}

type Platforms struct {
	setting.Toggle

	Required []string `json:"required"`
}

type Format struct {
	setting.Toggle

	MinimumVersion int `json:"minimum_version"`
}

func defaultLockfile() Lockfile {
	on := setting.Toggle{Enabled: true}
	return Lockfile{
		Toggle:      on,
		Committed:   on,
		LockedTools: on,
		Checksums:   on,
		Provenance: Provenance{
			Enabled:  true,
			Required: []string{},
			Trusted:  []string{"slsa", "github-attestations", "cosign", "minisign"},
		},
		Platforms: Platforms{Enabled: true, Required: []string{}},
		Format:    Format{Enabled: true},
	}
}
