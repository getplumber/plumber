package need

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/check"
)

var Workflows = check.Need{Name: "workflows", Paths: []string{"/" + model.WorkflowsDir + "/*"}, Offline: true}
