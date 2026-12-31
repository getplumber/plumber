package gitlab

import (
	"context"
	"path"
	"slices"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	"github.com/getplumber/plumber/v1/internal/catalog"
)

const catalogQuery = `query($fullPath: ID!) {
  ciCatalogResource(fullPath: $fullPath) {
    versions(first: 50) { nodes { name components { nodes { name } } } }
  }
}`

const notInCatalog = "does not exist or you don't have permission"

type lookup struct {
	project string
	prefix  string
}

type release struct {
	version    string
	components []string
}

func lookupOf(inc *model.ResolvedInclude) (lookup, bool) {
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

func (r *reader) latestVersions(ctx context.Context, includes []model.ResolvedInclude) {
	found := readEach(includes, lookupOf, func(l lookup) []release {
		releases, err := r.releases(ctx, l)
		if err != nil {
			r.log.Warn().Msgf("%s: the versions of %s aren't read, so its includes aren't checked for a newer one: %v", catalog.AnalyzerGitLab, l.project, err)
			r.degraded.NotRead("the versions of "+l.project, reason(err))
		}
		return releases
	})
	for i := range includes {
		if l, ok := lookupOf(&includes[i]); ok {
			includes[i].Plumber.Latest = model.NewestVersion(versionsOf(found[l], componentName(&includes[i])))
		}
	}
}

func (r *reader) releases(ctx context.Context, l lookup) ([]release, error) {
	if l.prefix == "" {
		return r.catalog(ctx, l.project)()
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

func (r *reader) catalog(ctx context.Context, project string) func() ([]release, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	read, ok := r.catalogs[project]
	if !ok {
		read = sync.OnceValues(func() ([]release, error) { return r.readCatalog(ctx, project) })
		r.catalogs[project] = read
	}
	return read
}

func (r *reader) readCatalog(ctx context.Context, project string) ([]release, error) {
	var data struct {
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
	}
	if err := r.s.Query(ctx, catalogQuery, project, &data); err != nil {
		if strings.Contains(err.Error(), notInCatalog) {
			return nil, nil
		}
		return nil, err
	}
	if data.Resource == nil {
		return nil, nil
	}
	var out []release
	for _, v := range data.Resource.Versions.Nodes {
		rel := release{version: v.Name}
		for _, c := range v.Components.Nodes {
			rel.components = append(rel.components, c.Name)
		}
		out = append(out, rel)
	}
	return out, nil
}

func componentName(inc *model.ResolvedInclude) string {
	if inc.Type != componentType {
		return ""
	}
	name, _, _ := strings.CutLast(path.Base(inc.Location), "@")
	return name
}

func versionsOf(releases []release, component string) []string {
	var out []string
	for _, rel := range releases {
		if component == "" || slices.Contains(rel.components, component) {
			out = append(out, rel.version)
		}
	}
	return out
}
