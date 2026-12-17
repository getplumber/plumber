package gitlab

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"sync"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

const (
	defaultCIFile = ".gitlab-ci.yml"
	parallelReads = 8
)

type Pipeline struct {
	ConfigPath string
	Files      fs.FS
	Merged     []byte
	Includes   []Include
	Variables  map[string]Variable
	LintError  error
}

type Include struct {
	Type     string
	Location string
	File     string
	Data     []byte
	Err      error
}

func (c *Client) Pipeline(ctx context.Context) (*Pipeline, error) {
	s, err := c.session(ctx)
	if err != nil {
		return nil, err
	}
	p := &Pipeline{ConfigPath: ciConfigPath(s.project), Files: s.repo}
	var lint *gitlab.ProjectLintResult
	var wg sync.WaitGroup
	wg.Go(func() { lint, p.LintError = s.lint(ctx) })
	wg.Go(func() { s.repo.read(p.ConfigPath) })
	wg.Go(func() { p.Variables = s.variables(ctx, c) })
	wg.Wait()
	if lint == nil {
		return p, nil
	}
	p.Merged = []byte(lint.MergedYaml)
	p.Includes = s.includes(ctx, c, lint.Includes)
	return p, nil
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

type source struct {
	project, ref, path string
	url                string
	file               string
	component          bool
}

func (s *session) includes(ctx context.Context, c *Client, list []gitlab.Include) []Include {
	out := make([]Include, len(list))
	sources := make([]source, len(list))
	reads := map[source]*fileRead{}
	sem := make(chan struct{}, parallelReads)
	var wg sync.WaitGroup
	for i, inc := range list {
		out[i] = Include{Type: inc.Type, Location: inc.Location}
		src, err := s.source(c, inc)
		if err != nil {
			out[i].Err = err
			continue
		}
		out[i].File, sources[i] = src.file, src
		if _, ok := reads[src]; ok {
			continue
		}
		r := &fileRead{}
		reads[src] = r
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			r.data, r.err = s.read(ctx, c, src)
		})
	}
	wg.Wait()
	for i := range list {
		if r, ok := reads[sources[i]]; ok && out[i].Err == nil {
			out[i].Data, out[i].Err = r.data, r.err
		}
	}
	return out
}

func (s *session) source(c *Client, inc gitlab.Include) (source, error) {
	if inc.Blob != "" {
		project, sha, file, err := splitBlob(c.URL, inc.Blob)
		if err != nil {
			return source{}, err
		}
		src := source{project: project, ref: sha, path: file, file: inc.Blob}
		if project == c.path && sha == s.sha {
			src.file = file
		}
		return src, nil
	}
	switch inc.Type {
	case "remote", "template":
		u := cmp.Or(inc.Raw, inc.Location)
		return source{url: u, file: u}, nil
	case "component":
		return componentSource(c, inc.Location)
	}
	return source{}, fmt.Errorf("include %s %s has no file to read", inc.Type, inc.Location)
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

func componentSource(c *Client, location string) (source, error) {
	path, version, ok := strings.Cut(location, "@")
	host, path, okHost := strings.Cut(path, "/")
	project, name, okName := strings.CutLast(path, "/")
	switch {
	case !ok || !okHost || !okName:
		return source{}, fmt.Errorf("component %s has no project, name and version", location)
	case host != c.host:
		return source{}, fmt.Errorf("component %s isn't on %s", location, c.host)
	case strings.HasPrefix(version, "~"):
		return source{}, fmt.Errorf("component %s: version %s isn't read", location, version)
	}
	return source{project: project, ref: version, path: "templates/" + name, file: location, component: true}, nil
}

func (s *session) read(ctx context.Context, c *Client, src source) ([]byte, error) {
	switch {
	case src.url != "":
		return s.get(ctx, src.url)
	case src.project == c.path && src.ref == s.sha:
		return s.repo.ReadFile(src.path)
	case src.component:
		data, err := readFile(ctx, s.gl, src.project, src.ref, src.path+".yml")
		if errors.Is(err, fs.ErrNotExist) {
			return readFile(ctx, s.gl, src.project, src.ref, src.path+"/template.yml")
		}
		return data, err
	}
	return readFile(ctx, s.gl, src.project, src.ref, src.path)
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
