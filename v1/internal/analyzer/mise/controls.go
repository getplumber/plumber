package mise

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/control/mise"
	"github.com/getplumber/plumber/v1/internal/check"
	configmise "github.com/getplumber/plumber/v1/pkg/config/mise"
)

func controls(s *configmise.Mise) []check.Control {
	return []check.Control{
		check.NewControl("mise", s, mise.Required(s), mise.Lockfile(s), mise.Versions(s), mise.Sources(s), mise.Tasks(s)),
	}
}
