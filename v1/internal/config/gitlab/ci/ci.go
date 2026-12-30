package ci

import "github.com/getplumber/plumber/v1/internal/config/control"

type CI struct {
	File      string    `json:"file,omitempty"`
	Image     Image     `json:"image"`
	Services  Services  `json:"services"`
	Cache     Cache     `json:"cache"`
	Script    Script    `json:"script"`
	Variables Variables `json:"variables"`
	Jobs      Jobs      `json:"jobs"`
	Runners   Runners   `json:"runners"`
	Include   Include   `json:"include"`
	Run       Run       `json:"run"`
}

func Default() CI {
	return CI{
		Image:     defaultImage(),
		Services:  defaultServices(),
		Cache:     defaultCache(),
		Script:    defaultScript(),
		Variables: defaultVariables(),
		Jobs:      defaultJobs(),
		Runners:   defaultRunners(),
		Include:   defaultInclude(),
		Run:       defaultRun(),
	}
}

func Controls() []control.Control {
	return []control.Control{image(), services(), cache(), script(), variables(), jobs(), runners(), include(), run()}
}
