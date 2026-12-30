package project

import "github.com/getplumber/plumber/v1/internal/config/control"

type Project struct {
	Protection     Protection     `json:"protection"`
	MergeRequest   MergeRequest   `json:"merge_request"`
	Members        Members        `json:"members"`
	SecurityPolicy SecurityPolicy `json:"security_policy"`
	Variables      Variables      `json:"variables"`
	Cache          Cache          `json:"cache"`
}

func Default() Project {
	return Project{
		Protection:     defaultProtection(),
		MergeRequest:   defaultMergeRequest(),
		Members:        defaultMembers(),
		SecurityPolicy: defaultSecurityPolicy(),
		Variables:      defaultVariables(),
		Cache:          defaultCache(),
	}
}

func Controls() []control.Control {
	return []control.Control{protection(), mergeRequest(), members(), securityPolicy(), variables(), cache()}
}
