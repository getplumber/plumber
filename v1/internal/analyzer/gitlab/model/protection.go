package model

type BranchRule struct {
	Pattern                   string `json:"pattern"`
	AllowForcePush            bool   `json:"allow_force_push"`
	CodeOwnerApprovalRequired bool   `json:"code_owner_approval_required"`
	PushLevels                []int  `json:"push_levels"`
	MergeLevels               []int  `json:"merge_levels"`
}

type TagRule struct {
	Pattern      string `json:"pattern"`
	CreateLevels []int  `json:"create_levels"`
}
