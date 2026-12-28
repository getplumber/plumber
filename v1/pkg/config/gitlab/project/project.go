package project

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Project struct {
	Protection     Protection     `json:"protection"`
	MergeRequest   MergeRequest   `json:"merge_request"`
	Members        Members        `json:"members"`
	SecurityPolicy SecurityPolicy `json:"security_policy"`
	Variables      Variables      `json:"variables"`
}

func Default() Project {
	return Project{
		Protection:     defaultProtection(),
		MergeRequest:   defaultMergeRequest(),
		Members:        defaultMembers(),
		SecurityPolicy: defaultSecurityPolicy(),
		Variables:      defaultVariables(),
	}
}

func Controls() []control.Control {
	return []control.Control{protection(), mergeRequest(), members(), securityPolicy(), variables()}
}
