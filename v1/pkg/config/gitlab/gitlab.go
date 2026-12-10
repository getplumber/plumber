// Package gitlab holds the GitLab controls of .plumber.yaml and their
// configuration. Each control's key path, such as
// container.image_must_not_use_forbidden_tags, is its name on the CLI and in
// the report, and the package of its policy under policies/gitlab.
package gitlab

// Gitlab holds the GitLab controls, grouped by topic. A control left nil is
// not configured and doesn't run.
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

// Default returns every GitLab control with its built-in default
// configuration, the values of defaultConfig/.plumber.yaml in the old CLI.
// Each call returns new values, so a caller can change them.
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
