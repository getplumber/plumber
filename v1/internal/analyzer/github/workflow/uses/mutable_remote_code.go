package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type mutableRemoteCodeInput struct {
	References []document.Reference        `json:"references"`
	Sources    map[string]*document.Source `json:"sources"`
	Own        *document.Source            `json:"own,omitempty"`
}

func MutableRemoteCode(cfg configworkflow.MutableRemoteCode) check.Check {
	return check.New("mutable_remote_code", "github.workflow.uses.mutable_remote_code", cfg, func(doc *document.Document) (any, error) {
		return mutableRemoteCodeInput{References: doc.References(), Sources: doc.ImportData.Sources, Own: doc.ImportData.OwnSource}, nil
	}).WithNeeds(need.Workflows, need.Imports, need.Sources).
		WarnsOffline("the sources of the actions aren't read, so mutable_remote_code only checks the action this repository publishes")
}
