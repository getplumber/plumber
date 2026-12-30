package github

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/github/model"
	providergithub "github.com/getplumber/plumber/v1/internal/provider/github"
)

type publicAdvisory struct {
	GhsaID      string `json:"ghsa_id"`
	WithdrawnAt string `json:"withdrawn_at"`
	CWEs        []struct {
		ID string `json:"cwe_id"`
	} `json:"cwes"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range string `json:"vulnerable_version_range"`
	} `json:"vulnerabilities"`
}

func (r *importReader) anonymous(ctx context.Context, s *providergithub.Session, level []imported) []definition {
	var names []string
	for _, imp := range level {
		if imp.asks.advisories {
			names = append(names, imp.ref.Repository())
		}
	}
	found, err := r.publicAdvisories(ctx, s, names)
	out := make([]definition, len(level))
	for n, imp := range level {
		out[n].err = errNoToken
		if imp.asks.advisories {
			out[n].vulnerabilities, out[n].advisoriesErr = found[imp.ref.Repository()], err
		}
	}
	return out
}

func (r *importReader) publicAdvisories(ctx context.Context, s *providergithub.Session, names []string) (map[string][]model.SecurityVulnerability, error) {
	found := map[string][]model.SecurityVulnerability{}
	for part := range slices.Chunk(names, pageSize) {
		advisories, err := readPages[publicAdvisory](ctx, s, fmt.Sprintf("advisories?ecosystem=actions&affects=%s&per_page=%d", url.QueryEscape(strings.Join(part, ",")), pageSize))
		if err != nil {
			return nil, err
		}
		for _, a := range advisories {
			r.addAdvisory(found, a)
		}
	}
	return found, nil
}

func (r *importReader) addAdvisory(found map[string][]model.SecurityVulnerability, a publicAdvisory) {
	ids := []string{}
	for _, cwe := range a.CWEs {
		ids = append(ids, cwe.ID)
	}
	r.doc.ImportData.Categories[a.GhsaID] = ids
	for _, v := range a.Vulnerabilities {
		if v.Package.Ecosystem != "actions" {
			continue
		}
		var out model.SecurityVulnerability
		out.Advisory.GhsaID, out.Advisory.WithdrawnAt = a.GhsaID, a.WithdrawnAt
		out.Package.Name, out.VulnerableVersionRange = v.Package.Name, v.Range
		name := strings.ToLower(v.Package.Name)
		found[name] = append(found[name], out)
	}
}
