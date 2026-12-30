package uses

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/github/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/github/need"
	"github.com/getplumber/plumber/v1/internal/check"
	configworkflow "github.com/getplumber/plumber/v1/internal/config/github/workflow"
)

type cvesInput struct {
	References []document.Reference   `json:"references"`
	Versions   map[string]*model.Span `json:"versions"`
	Advisories map[string][]advisory  `json:"advisories"`
}

type advisory struct {
	ID        string        `json:"id"`
	Affected  []model.Bound `json:"affected"`
	Readable  bool          `json:"readable"`
	Withdrawn bool          `json:"withdrawn"`
}

func KnownCVEs(cfg configworkflow.KnownCVEs) check.Check {
	return check.New("known_cves", "github.workflow.uses.known_cves", cfg, func(doc *document.Document) (any, error) {
		return cvesOf(doc), nil
	}).WithNeeds(need.Workflows, need.Imports, need.Advisories)
}

func cvesOf(doc *document.Document) cvesInput {
	in := cvesInput{References: doc.References(), Versions: map[string]*model.Span{}, Advisories: map[string][]advisory{}}
	for repository, vulnerabilities := range doc.ImportData.Vulnerabilities {
		for _, v := range vulnerabilities {
			bounds, ok := model.Bounds(v.VulnerableVersionRange)
			in.Advisories[repository] = append(in.Advisories[repository], advisory{
				ID: v.Advisory.GhsaID, Affected: bounds, Readable: ok, Withdrawn: v.Advisory.WithdrawnAt != "",
			})
		}
	}
	for _, ref := range in.References {
		versions := versionsOf(ref, doc.ImportData.Tags)
		if versions != nil && len(in.Advisories[ref.Repository]) > 0 {
			in.Versions[ref.Revision] = versions
		}
	}
	return in
}

func versionsOf(ref document.Reference, tags map[string]string) *model.Span {
	if ref.CommitSHA {
		return model.TagVersions(tags[document.TagKey(ref.Repository, ref.Ref)])
	}
	return model.TagVersions(ref.Ref)
}
