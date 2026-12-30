// Package workflow describes the issues of the github.workflow controls.
package workflow

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{container(), services(), env(), run(), jobs(), runners(), uses(), secrets(), triggers(), permissions(), syntax()}
}
