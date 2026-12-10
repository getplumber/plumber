package gitlab

type Gitlab struct {
	Container    Container    `json:"container,omitzero"`
	Protection   Protection   `json:"protection,omitzero"`
	MergeRequest MergeRequest `json:"merge_request,omitzero"`
	Project      Project      `json:"project,omitzero"`
	Variables    Variables    `json:"variables,omitzero"`
	Pipeline     Pipeline     `json:"pipeline,omitzero"`
	Includes     Includes     `json:"includes,omitzero"`
	Components   Components   `json:"components,omitzero"`
	Functions    Functions    `json:"functions,omitzero"`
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
