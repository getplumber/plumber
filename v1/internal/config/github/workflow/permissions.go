package workflow

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Permissions struct {
	setting.Toggle

	MissingPermissions  MissingPermissions  `json:"missing_permissions"`
	WriteAllPermissions WriteAllPermissions `json:"write_all_permissions"`
}

type MissingPermissions struct {
	setting.Toggle
}

type WriteAllPermissions struct {
	setting.Toggle
}

func defaultPermissions() Permissions {
	return Permissions{
		Enabled: true,
		MissingPermissions: MissingPermissions{
			Enabled: true,
		},
		WriteAllPermissions: WriteAllPermissions{
			Enabled: true,
		},
	}
}
