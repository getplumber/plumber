// Package gitlab holds the GitLab controls and their configuration. Each JSON key
// path, such as container.image_must_not_use_forbidden_tags, is the package
// of the control's policy under policies/gitlab.
package gitlab

// Gitlab holds the GitLab controls to run, grouped by topic. A control left nil
// doesn't run.
type Gitlab struct {
	Container Container `json:"container,omitzero"`
}

// Default returns every GitLab control with its default configuration, as
// defaultConfig/.plumber.yaml of the old CLI sets it. Each call returns new
// values.
func Default() *Gitlab {
	return &Gitlab{
		Container: Container{
			ImageMustNotUseForbiddenTags: &ImageMustNotUseForbiddenTags{
				Tags:                 []string{"latest", "dev", "development", "staging", "main", "master"},
				MustBePinnedByDigest: true,
			},
		},
	}
}
