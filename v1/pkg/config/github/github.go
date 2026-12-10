package github

type Github struct {
	Container  Container  `json:"container,omitzero"`
	Protection Protection `json:"protection,omitzero"`
	Pipeline   Pipeline   `json:"pipeline,omitzero"`
	Actions    Actions    `json:"actions,omitzero"`
	Secrets    Secrets    `json:"secrets,omitzero"`
	Workflow   Workflow   `json:"workflow,omitzero"`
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
