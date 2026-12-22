package gitlab

import (
	"context"
	"path"
	"slices"
	"strings"

	goversion "github.com/hashicorp/go-version"
	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/pkg/config"
)

const catalogQuery = `query($fullPath: ID!) {
  ciCatalogResource(fullPath: $fullPath) {
    versions(first: 50) { nodes { name components { nodes { name } } } }
  }
}`

type lookup struct {
	project string
	prefix  string
}

type release struct {
	version    string
	components []string
}

func lookupOf(inc *model.Include) (lookup, bool) {
	switch {
	case inc.Project == "":
		return lookup{}, false
	case inc.Type == componentType:
		return lookup{project: inc.Project}, true
	case model.Kind(inc.Type) == "project":
		if name, _, ok := model.PinnedVersion(inc.Ref); ok {
			return lookup{project: inc.Project, prefix: name + "@"}, true
		}
	}
	return lookup{}, false
}

func (r *reader) latestVersions(ctx context.Context, includes []model.Include) {
	found := readEach(includes, lookupOf, func(l lookup) []release {
		releases, err := r.releases(ctx, l)
		if err != nil {
			r.log.Warn().Msgf("%s: the versions of %s aren't read, so its includes aren't checked for a newer one: %v", config.AnalyzerGitLab, l.project, err)
			r.degraded.NotRead("the versions of "+l.project, reason(err))
		}
		return releases
	})
	for i := range includes {
		if l, ok := lookupOf(&includes[i]); ok {
			includes[i].Latest = newest(versionsOf(found[l], &includes[i]))
		}
	}
}

func (r *reader) releases(ctx context.Context, l lookup) ([]release, error) {
	if l.prefix == "" {
		return r.catalog(ctx, l.project)
	}
	var out []release
	opt := &gitlab.ListTagsOptions{PerPage: perPage, Search: new("^" + l.prefix)}
	tags := func(p gitlab.PaginationOptionFunc) ([]*gitlab.Tag, *gitlab.Response, error) {
		return r.s.API.Tags.ListTags(l.project, opt, p, gitlab.WithContext(ctx))
	}
	for tag, err := range gitlab.Scan2(tags) {
		if err != nil {
			return nil, err
		}
		if v, ok := strings.CutPrefix(tag.Name, l.prefix); ok && v != "" {
			out = append(out, release{version: v})
		}
	}
	return out, nil
}

func (r *reader) catalog(ctx context.Context, project string) ([]release, error) {
	var resp struct {
		Data struct {
			Resource *struct {
				Versions struct {
					Nodes []struct {
						Name       string `json:"name"`
						Components struct {
							Nodes []struct {
								Name string `json:"name"`
							} `json:"nodes"`
						} `json:"components"`
					} `json:"nodes"`
				} `json:"versions"`
			} `json:"ciCatalogResource"`
		} `json:"data"`
	}
	query := gitlab.GraphQLQuery{Query: catalogQuery, Variables: map[string]any{"fullPath": project}}
	if _, err := r.s.API.GraphQL.Do(query, &resp, gitlab.WithContext(ctx)); err != nil {
		return nil, err
	}
	if resp.Data.Resource == nil {
		return nil, nil
	}
	var out []release
	for _, v := range resp.Data.Resource.Versions.Nodes {
		rel := release{version: v.Name}
		for _, c := range v.Components.Nodes {
			rel.components = append(rel.components, c.Name)
		}
		out = append(out, rel)
	}
	return out, nil
}

func versionsOf(releases []release, inc *model.Include) []string {
	component := ""
	if inc.Type == componentType {
		component, _, _ = strings.CutLast(path.Base(inc.Location), "@")
	}
	var out []string
	for _, rel := range releases {
		if component == "" || slices.Contains(rel.components, component) {
			out = append(out, rel.version)
		}
	}
	return out
}

func newest(versions []string) string {
	if len(versions) == 0 {
		return ""
	}
	return slices.MaxFunc(versions, compareVersions)
}

func compareVersions(a, b string) int {
	va, errA := goversion.NewVersion(a)
	vb, errB := goversion.NewVersion(b)
	if errA == nil && errB == nil {
		return va.Compare(vb)
	}
	return strings.Compare(a, b)
}
