package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
	"golang.org/x/sync/errgroup"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const (
	defaultCIFile = ".gitlab-ci.yml"
	parallelReads = 8
)

func (s *session) readPipeline(ctx context.Context) *model.Pipeline {
	files := repoFS{ctx: ctx, s: s}
	p := &model.Pipeline{Project: s.describe(), ConfigPath: ciConfigPath(s.project), Files: files}
	var lint *gitlab.ProjectLintResult
	var wg sync.WaitGroup
	wg.Go(func() { lint, p.LintError = s.lint(ctx) })
	wg.Go(func() { _, _ = files.ReadFile(p.ConfigPath) }) //nolint:errcheck // a read ahead: Resolve reads the file again from the cache and reports its error
	wg.Go(func() { p.Variables = s.variables(ctx) })
	wg.Wait()
	if lint == nil {
		return p
	}
	p.Merged = []byte(lint.MergedYaml)
	p.Includes = s.includes(ctx, lint.Includes)
	return p
}

func (s *session) describe() model.Project {
	host := strings.ToLower(s.host)
	registry := "registry." + host
	if prefix := strings.TrimSpace(s.project.ContainerRegistryImagePrefix); prefix != "" {
		registry, _, _ = strings.Cut(strings.ToLower(prefix), "/")
	}
	return model.Project{Path: s.project.PathWithNamespace, Host: host, RegistryHost: registry}
}

func ciConfigPath(p *gitlab.Project) string {
	return strings.TrimPrefix(cmp.Or(p.CIConfigPath, defaultCIFile), "/")
}

func (s *session) lint(ctx context.Context) (*gitlab.ProjectLintResult, error) {
	r, _, err := s.gl.Validate.ProjectLint(s.project.ID, &gitlab.ProjectLintOptions{ContentRef: new(s.sha)}, gitlab.WithContext(ctx))
	switch {
	case err != nil:
		return nil, fmt.Errorf("the lint API failed: %w", err)
	case !r.Valid:
		return nil, fmt.Errorf("GitLab finds the pipeline invalid: %s", strings.Join(r.Errors, "; "))
	}
	return r, nil
}

func (s *session) includes(ctx context.Context, list []gitlab.Include) []model.Include {
	out := make([]model.Include, len(list))
	var g errgroup.Group
	g.SetLimit(parallelReads)
	for i, inc := range list {
		out[i] = model.Include{Type: inc.Type, Location: inc.Location}
		src, file, err := s.source(inc)
		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].File = file
		g.Go(func() error {
			out[i].Data, out[i].Err = s.fetch(ctx, src)
			return nil
		})
	}
	_ = g.Wait() //nolint:errcheck // no read returns an error: each include keeps its own
	return out
}

func (s *session) source(inc gitlab.Include) (src source, file string, err error) {
	if inc.Blob != "" {
		project, sha, file, err := splitBlob(s.url, inc.Blob)
		if err != nil {
			return source{}, "", err
		}
		src := source{project: project, ref: sha, path: file}
		if project == s.path && sha == s.sha {
			return src, file, nil
		}
		return src, inc.Blob, nil
	}
	switch inc.Type {
	case "remote", "template":
		u := cmp.Or(inc.Raw, inc.Location)
		return source{url: u}, u, nil
	case "component":
		src, err := componentSource(s.host, inc.Location)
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
	case strings.HasPrefix(version, "~"):
		return source{}, fmt.Errorf("component %s: version %s isn't read", location, version)
	}
	return source{project: project, ref: version, path: "templates/" + name, component: true}, nil
}

func (s *session) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", u, err)
	}
	resp, err := s.http.Do(req)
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
