package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	schemagitlab "github.com/getplumber/plumber/v1/internal/schema/gitlab"
)

// controls maps the Gitlab schema to the policy engine's model: one
// policy.Control per control of the schema, at its path, turned off when s
// doesn't set it. A new control of the schema gets its line here.
func controls(s *schemagitlab.Gitlab) []policy.Control {
	var out []policy.Control
	out = policy.Add(out, "container.image_must_not_use_forbidden_tags", s.Container.ImageMustNotUseForbiddenTags)
	return out
}
