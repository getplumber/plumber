// Package schema holds the controls of each provider, with their
// configuration: the model .plumber.yaml will fill. The policy engine has its
// own model, policy.Control, which each provider maps a schema to.
package schema

import (
	"github.com/getplumber/plumber/v1/internal/schema/github"
	"github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

// Plumber holds the controls of the provider being analyzed. Only one of
// its fields is set.
type Plumber struct {
	Github *github.Github `json:"github,omitempty"`
	Gitlab *gitlab.Gitlab `json:"gitlab,omitempty"`
}
