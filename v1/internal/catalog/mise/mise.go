// Package mise describes the issues of the mise controls.
package mise

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{config(), lockfile(), versions(), sources(), tasks()}
}
