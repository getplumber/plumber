// Package github holds the GitHub controls of .plumber.yaml and their
// configuration. Each control's key path, such as
// container.image_must_not_use_forbidden_tags, is its name on the CLI and in
// the report, and the package of its policy under policies/github.
package github

// Github holds the GitHub controls, grouped by topic. A control left nil is
// not configured and doesn't run.
type Github struct {
	Container  Container  `json:"container,omitzero"`
	Protection Protection `json:"protection,omitzero"`
	Pipeline   Pipeline   `json:"pipeline,omitzero"`
	Actions    Actions    `json:"actions,omitzero"`
	Secrets    Secrets    `json:"secrets,omitzero"`
	Workflow   Workflow   `json:"workflow,omitzero"`
}

// Default returns every GitHub control with its built-in default
// configuration, the values of defaultConfig/.plumber.yaml in the old CLI.
// Each call returns new values, so a caller can change them.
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
