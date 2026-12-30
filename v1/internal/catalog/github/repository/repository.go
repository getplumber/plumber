// Package repository describes the issues of the github.repository controls.
package repository

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{protection()}
}
