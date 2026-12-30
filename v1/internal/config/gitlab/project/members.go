package project

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Members struct {
	setting.Toggle

	Quota MemberQuota `json:"quota"`
}

type MemberQuota struct {
	setting.Toggle

	OwnerMin *int `json:"owner_min,omitzero"`

	OwnerMax *int `json:"owner_max,omitzero"`

	MaintainerMin *int `json:"maintainer_min,omitzero"`

	MaintainerMax *int `json:"maintainer_max,omitzero"`

	DeveloperMin *int `json:"developer_min,omitzero"`

	DeveloperMax *int `json:"developer_max,omitzero"`

	TotalMin *int `json:"total_min,omitzero"`

	TotalMax *int `json:"total_max,omitzero"`
}

func defaultMembers() Members {
	return Members{Enabled: true}
}
