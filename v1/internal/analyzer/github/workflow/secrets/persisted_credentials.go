package secrets

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type credentialsInput struct {
	Checkouts []checkout `json:"checkouts"`
	Uploads   []upload   `json:"uploads"`
}

type checkout struct {
	File               string `json:"file"`
	Line               int    `json:"line"`
	Job                string `json:"job"`
	Uses               string `json:"uses"`
	Ref                string `json:"ref"`
	PersistCredentials string `json:"persist_credentials"`
	Directory          string `json:"directory"`
	Later              []int  `json:"later"`
}

type upload struct {
	File        string    `json:"file"`
	Line        int       `json:"line"`
	Uses        string    `json:"uses"`
	Ref         string    `json:"ref"`
	HiddenFiles string    `json:"hidden_files"`
	Patterns    []pattern `json:"patterns"`
}

type pattern struct {
	Text    string `json:"text"`
	Path    string `json:"path"`
	Exclude bool   `json:"exclude"`
}

func PersistedCredentials(cfg configworkflow.PersistedCredentials) check.Check {
	return check.New("persisted_credentials", "github.workflow.secrets.persisted_credentials", cfg, func(doc *document.Document) (any, error) {
		return credentials(doc), nil
	}).WithNeeds(need.Workflows, need.Imports)
}

func credentials(doc *document.Document) credentialsInput {
	o := newOrder(doc)
	for _, w := range doc.AllWorkflows() {
		o.workflow(w)
	}
	return o.input()
}
