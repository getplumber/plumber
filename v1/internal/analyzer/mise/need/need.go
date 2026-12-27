package need

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var Configs = check.Need{Name: "configs", Paths: model.ConfigPatterns, Offline: true}
