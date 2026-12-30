package repository

import "github.com/getplumber/plumber/v1/internal/catalog"

func Controls() []catalog.Control {
	return []catalog.Control{protection()}
}
