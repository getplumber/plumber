package gitlab

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Gitlab struct {
	CIFile       string       `json:"ci_file,omitempty"`
	Container    Container    `json:"container"`
	Protection   Protection   `json:"protection"`
	MergeRequest MergeRequest `json:"merge_request"`
	Project      Project      `json:"project"`
	Variables    Variables    `json:"variables"`
	Pipeline     Pipeline     `json:"pipeline"`
	Includes     Includes     `json:"includes"`
	Components   Components   `json:"components"`
	Functions    Functions    `json:"functions"`
}

func Default() *Gitlab {
	return &Gitlab{
		Container:    defaultContainer(),
		Protection:   defaultProtection(),
		MergeRequest: defaultMergeRequest(),
		Project:      defaultProject(),
		Variables:    defaultVariables(),
		Pipeline:     defaultPipeline(),
		Includes:     defaultIncludes(),
		Components:   defaultComponents(),
		Functions:    defaultFunctions(),
	}
}

func Controls() []control.Control {
	return []control.Control{
		container(),
		protection(),
		pipeline(),
		mergeRequest(),
		project(),
		variables(),
		includes(),
		components(),
		functions(),
	}
}
