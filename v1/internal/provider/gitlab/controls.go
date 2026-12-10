package gitlab

import (
	"github.com/getplumber/plumber/v1/internal/policy"
	configgitlab "github.com/getplumber/plumber/v1/pkg/config/gitlab"
)

func controls(s *configgitlab.Gitlab) []policy.Control {
	var out []policy.Control
	out = policy.Add(out, "container.image_must_not_use_forbidden_tags", s.Container.ImageMustNotUseForbiddenTags)
	return out
}
