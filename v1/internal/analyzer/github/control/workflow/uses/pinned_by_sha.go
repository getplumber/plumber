package uses

import (
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/pkg/config/github/workflow"
)

const unknownRepository = "the repository isn't known without " + document.RepositoryVariable + ", so its own actions and its owner's aren't recognized"

type pinnedInput struct {
	References []document.Reference         `json:"references"`
	Revisions  map[string]document.Revision `json:"revisions"`
	Lockfile   *model.Lockfile              `json:"lockfile,omitempty"`
	Callers    map[string][]document.Caller `json:"callers"`
	Repository string                       `json:"repository"`
	Config     pinnedSettings               `json:"config"`
}

type pinnedSettings struct {
	TrustedOwners []string `json:"trusted_owners"`
}

func PinnedBySHA(cfg configworkflow.PinnedBySHA) check.Check {
	settings := pinnedSettings{TrustedOwners: []string{}}
	for _, owner := range cfg.TrustedOwners {
		if !strings.Contains(owner, "/") {
			owner = strings.ToLower(owner)
		}
		settings.TrustedOwners = append(settings.TrustedOwners, model.FoldName(owner))
	}
	return check.New("pinned_by_sha", "github.workflow.uses.pinned_by_sha", cfg, func(doc *document.Document) (any, error) {
		return pinnedInput{
			References: doc.References(), Revisions: doc.Facts.Revisions, Lockfile: doc.Lockfile, Callers: doc.Callers(),
			Repository: repository(doc), Config: settings,
		}, nil
	}).Reads(need.Workflows, need.Imports, check.Optional(need.Revisions), check.Optional(need.Lockfile)).
		WarnsOffline("the releases of the actions aren't read, so pinned_by_sha also flags the tag of an immutable release").
		WarnsOffline(unknownRepository, document.RepositoryVariable)
}

func repository(doc *document.Document) string {
	_, name, _ := strings.Cut(doc.Repository, "/")
	return strings.ToLower(name)
}
