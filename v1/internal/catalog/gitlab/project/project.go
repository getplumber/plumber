// Package project describes the issues of the gitlab.project controls.
package project

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{protection(), mergeRequest(), members(), securityPolicy(), variables(), cache()}
}
