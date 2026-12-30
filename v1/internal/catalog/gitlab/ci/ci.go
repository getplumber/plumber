// Package ci describes the issues of the gitlab.ci controls.
package ci

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{image(), services(), cache(), script(), variables(), jobs(), runners(), include(), run()}
}
