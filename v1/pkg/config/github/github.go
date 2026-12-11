package github

import "github.com/getplumber/plumber/v1/pkg/config/control"

type Github struct {
	Container  Container  `json:"container"`
	Protection Protection `json:"protection"`
	Pipeline   Pipeline   `json:"pipeline"`
	Actions    Actions    `json:"actions"`
	Secrets    Secrets    `json:"secrets"`
	Workflow   Workflow   `json:"workflow"`
}

func Default() *Github {
	return &Github{
		Container:  defaultContainer(),
		Protection: defaultProtection(),
		Pipeline:   defaultPipeline(),
		Actions:    defaultActions(),
		Secrets:    defaultSecrets(),
		Workflow:   defaultWorkflow(),
	}
}

func Controls() []control.Control {
	return []control.Control{
		container(),
		protection(),
		pipeline(),
		actions(),
		secrets(),
		workflow(),
	}
}
