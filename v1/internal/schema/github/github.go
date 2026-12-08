// Package github holds the GitHub controls and their configuration. Each JSON key
// path, such as container.image_must_not_use_forbidden_tags, is the package
// of the control's policy under policies/github.
package github

// Github holds the GitHub controls to run, grouped by topic. A control left nil
// doesn't run.
type Github struct {
	Container Container `json:"container,omitzero"`
}

// Default returns every GitHub control with its default configuration, as
// defaultConfig/.plumber.yaml of the old CLI sets it. Each call returns new
// values.
func Default() *Github {
	return &Github{
		Container: Container{
			ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
				Tags:                 []string{"latest", "dev", "development", "staging", "main", "master"},
				MustBePinnedByDigest: true,
			},
		},
	}
}
