package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

const parallelReads = 8

func (r *reader) readPipeline(ctx context.Context) *model.Pipeline {
	files := r.repository(ctx, r.s.Path, r.s.SHA)
	p := &model.Pipeline{ConfigPath: ciConfigPath(r.s.Project), Files: files}
	if p.External = r.externalConfig(ctx, p.ConfigPath); p.External != nil {
		p.LintError = errExternalConfig
		return p
	}
	var lint *gitlab.ProjectLintResult
	var wg sync.WaitGroup
	wg.Go(func() { lint, p.LintError = r.lint(ctx) })
	wg.Go(func() { _, _ = files.ReadFile(p.ConfigPath) }) //nolint:errcheck // a read ahead: Resolve reads the file again from the cache and reports its error
	wg.Wait()
	if lint == nil {
		return p
	}
	p.Merged = []byte(lint.MergedYaml)
	p.Includes = r.includes(ctx, lint.Includes)
	return p
}

func ciConfigPath(p *gitlab.Project) string {
	return strings.TrimPrefix(cmp.Or(p.CIConfigPath, ConfigPath), "/")
}

var fileOfProject = regexp.MustCompile(`^([^@]+ya?ml)@([^:]+)(?::(.+))?$`)

func (r *reader) externalConfig(ctx context.Context, path string) *model.ExternalConfig {
	if strings.HasPrefix(path, "https://") || strings.HasPrefix(path, "http://") {
		return &model.ExternalConfig{
			Files: urlFS{ctx: ctx, r: r, url: path}, Path: ConfigPath,
			Address: func(string) string { return path }, Origin: model.Origin{Kind: "remote", Location: path},
		}
	}
	m := fileOfProject.FindStringSubmatch(path)
	if m == nil {
		return nil
	}
	file, project, ref := strings.TrimPrefix(m[1], "/"), m[2], cmp.Or(m[3], "HEAD")
	blobs := r.s.URL + "/" + project + "/-/blob/" + ref + "/"
	return &model.ExternalConfig{
		Files: r.repository(ctx, project, ref), Path: file,
		Address: func(name string) string { return blobs + name }, Origin: model.Origin{Kind: "project", Location: file, Project: project, Ref: m[3]},
	}
}

var (
	errExternalConfig  = errors.New("GitLab doesn't resolve a CI file kept outside the project")
	errInvalidPipeline = errors.New("GitLab finds the pipeline invalid")
	errPublicPipeline  = errors.New("GitLab finds the pipeline invalid without a token")
)

func (r *reader) lint(ctx context.Context) (*gitlab.ProjectLintResult, error) {
	res, _, err := r.s.API.Validate.ProjectLint(r.s.Project.ID, &gitlab.ProjectLintOptions{ContentRef: new(r.s.SHA)}, gitlab.WithContext(ctx))
	switch {
	case r.s.Anonymous && providergitlab.Forbidden(err):
		return nil, errNoToken
	case err != nil:
		return nil, fmt.Errorf("the lint API failed: %w", err)
	case !res.Valid && r.s.Anonymous:
		return nil, fmt.Errorf("%w: %s", errPublicPipeline, strings.Join(res.Errors, "; "))
	case !res.Valid && slices.ContainsFunc(res.Errors, hiddenInclude):
		return nil, fmt.Errorf("%w: %s", errHiddenInclude, strings.Join(res.Errors, "; "))
	case !res.Valid:
		return nil, fmt.Errorf("%w: %s", errInvalidPipeline, strings.Join(res.Errors, "; "))
	}
	return res, nil
}

func hiddenInclude(message string) bool {
	return strings.Contains(message, "not found or access denied!") || strings.Contains(message, "project does not exist or you don't have sufficient permissions")
}

func (r *reader) includes(ctx context.Context, list []gitlab.Include) []model.ResolvedInclude {
	out := make([]model.ResolvedInclude, len(list))
	origins := includeOrigins(list, r.s.Path, r.s.URL)
	bundle := -1
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for i, inc := range list {
		out[i] = model.ResolvedInclude{Type: inc.Type, Location: inc.Location, Project: extra(inc, "project"), Ref: extra(inc, "ref"), Plumber: model.ResolvedIncludeFacts{Origin: origins[i]}}
		if inc.Type == componentType {
			bundle = -1
			if inc.Blob == "" {
				bundle = i
			}
			if at, err := componentSource(r.s.Host, inc.Location); err == nil {
				out[i].Project, out[i].Ref = at.project, at.ref
			}
		}
		src, file, err := r.source(inc)
		if inc.Type == "local" && inc.Blob == "" && bundle >= 0 {
			src, file, err = r.source(list[bundle])
			src.path, src.component = strings.TrimPrefix(inc.Location, "/"), false
			out[i].Plumber.Origin = origins[bundle]
		}
		if err != nil {
			out[i].Plumber.Err = err
			continue
		}
		out[i].Plumber.ReportedFile, out[i].Plumber.InProject = file, inc.Blob != "" && file != inc.Blob
		g.Go(func() error {
			out[i].Plumber.Data, out[i].Plumber.Err = r.fetchComponent(ctx, src)
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no read returns an error: each include keeps its own
	return out
}

func extra(inc gitlab.Include, key string) string {
	if v, ok := inc.Extra[key].(string); ok {
		return v
	}
	return ""
}

func includeOrigins(list []gitlab.Include, self, base string) []model.Origin {
	type at struct {
		project, sha string
		ok           bool
	}
	from := make([]at, len(list))
	for i, inc := range list {
		if project, sha, _, err := splitBlob(base, inc.Blob); err == nil {
			from[i] = at{project, sha, true}
		}
	}
	parent := func(i int) int {
		inc := list[i]
		if inc.ContextProject == "" || strings.EqualFold(inc.ContextProject, self) {
			return -1
		}
		return slices.IndexFunc(from, func(f at) bool {
			return f.ok && strings.EqualFold(f.project, inc.ContextProject) && f.sha == inc.ContextSHA
		})
	}
	out := make([]model.Origin, len(list))
	for i := range list {
		top := i
		for range list {
			p := parent(top)
			if p < 0 || p == top {
				break
			}
			top = p
		}
		out[i] = model.Origin{
			Kind: model.Kind(list[top].Type), Location: list[top].Location,
			Project: extra(list[top], "project"), Ref: extra(list[top], "ref"),
		}
	}
	return out
}

func (r *reader) source(inc gitlab.Include) (src source, file string, err error) {
	if inc.Blob != "" {
		project, sha, file, err := splitBlob(r.s.URL, inc.Blob)
		if err != nil {
			return source{}, "", err
		}
		src := source{project: project, ref: sha, path: file}
		if project == r.s.Path && sha == r.s.SHA {
			return src, file, nil
		}
		return src, inc.Blob, nil
	}
	switch inc.Type {
	case "remote", "template":
		u := cmp.Or(inc.Raw, inc.Location)
		return source{url: u}, u, nil
	case componentType:
		src, err := componentSource(r.s.Host, inc.Location)
		return src, inc.Location, err
	}
	return source{}, "", fmt.Errorf("include %s %s has no file to read", inc.Type, inc.Location)
}

func splitBlob(base, blob string) (project, sha, file string, err error) {
	rest, ok := strings.CutPrefix(blob, base+"/")
	if ok {
		project, rest, ok = strings.Cut(rest, "/-/blob/")
	}
	if ok {
		sha, file, ok = strings.Cut(rest, "/")
	}
	if !ok || project == "" || sha == "" || file == "" {
		return "", "", "", fmt.Errorf("include %s isn't a file of %s", blob, base)
	}
	if f, err := url.PathUnescape(file); err == nil {
		file = f
	}
	return project, sha, file, nil
}

func componentSource(host, location string) (source, error) {
	path, version, ok := strings.Cut(location, "@")
	at, path, okHost := strings.Cut(path, "/")
	project, name, okName := strings.CutLast(path, "/")
	switch {
	case !ok || !okHost || !okName:
		return source{}, fmt.Errorf("component %s has no project, name and version", location)
	case at != host:
		return source{}, fmt.Errorf("component %s isn't on %s", location, host)
	}
	return source{project: project, ref: version, path: "templates/" + name, component: true, name: name}, nil
}

func (r *reader) fetchComponent(ctx context.Context, src source) ([]byte, error) {
	if src.name != "" && model.PartialVersion(src.ref) {
		releases, err := r.catalog(ctx, src.project)()
		if err != nil {
			return nil, err
		}
		src.ref = cmp.Or(model.ResolvePartial(versionsOf(releases, src.name), src.ref), src.ref)
	}
	src.name = ""
	return r.fetch(ctx, src)
}

func (r *reader) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	resp, err := r.s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	data, err := io.ReadAll(resp.Body)
	if err = errors.Join(err, resp.Body.Close()); err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("read %s: %s", u, resp.Status)
	}
	return data, nil
}
