package workflow

import "github.com/getplumber/plumber/v1/internal/config/control"

type Workflow struct {
	Container   Container   `json:"container"`
	Services    Services    `json:"services"`
	Env         Env         `json:"env"`
	Run         Run         `json:"run"`
	Jobs        Jobs        `json:"jobs"`
	Runners     Runners     `json:"runners"`
	Uses        Uses        `json:"uses"`
	Secrets     Secrets     `json:"secrets"`
	Triggers    Triggers    `json:"triggers"`
	Permissions Permissions `json:"permissions"`
	Syntax      Syntax      `json:"syntax"`
}

func Default() Workflow {
	return Workflow{
		Container:   defaultContainer(),
		Services:    defaultServices(),
		Env:         defaultEnv(),
		Run:         defaultRun(),
		Jobs:        defaultJobs(),
		Runners:     defaultRunners(),
		Uses:        defaultUses(),
		Secrets:     defaultSecrets(),
		Triggers:    defaultTriggers(),
		Permissions: defaultPermissions(),
		Syntax:      defaultSyntax(),
	}
}

func Controls() []control.Control {
	return []control.Control{container(), services(), env(), run(), jobs(), runners(), uses(), secrets(), triggers(), permissions(), syntax()}
}
