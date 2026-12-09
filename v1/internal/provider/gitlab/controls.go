package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

// controls maps the Gitlab section of .plumber.yaml to the policy engine's
// model: one policy.Control per control that has a policy, at its path,
// turned off when s doesn't set it or turns it off. A control gets its line
// here when its policy is written.
func controls(s *configgitlab.Gitlab) []policy.Control {
	var out []policy.Control
	out = policy.Add(out, "container.image_must_not_use_forbidden_tags", s.Container.ImageMustNotUseForbiddenTags)
	return out
}
