package gitlab

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sync"
	"testing/fstest"

	gitlab "gitlab.com/gitlab-org/api/client-go"
)

type repoFS struct {
	ctx context.Context
	s   *session
}

func (r repoFS) Open(name string) (fs.File, error) {
	data, err := r.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return fstest.MapFS{name: {Data: data}}.Open(name)
}

func (r repoFS) ReadFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	return r.s.fetch(r.ctx, source{project: r.s.path, ref: r.s.sha, path: name})
}

type source struct {
	project, ref, path string
	url                string
	component          bool
}

func (s *session) fetch(ctx context.Context, src source) ([]byte, error) {
	s.mu.Lock()
	read, ok := s.reads[src]
	if !ok {
		read = sync.OnceValues(func() ([]byte, error) { return s.read(ctx, src) })
		s.reads[src] = read
	}
	s.mu.Unlock()
	return read()
}

func (s *session) read(ctx context.Context, src source) ([]byte, error) {
	switch {
	case src.url != "":
		return s.get(ctx, src.url)
	case src.component:
		var tpl []byte
		var tplErr error
		var wg sync.WaitGroup
		wg.Go(func() { tpl, tplErr = s.readFile(ctx, src.project, src.ref, src.path+"/template.yml") })
		data, err := s.readFile(ctx, src.project, src.ref, src.path+".yml")
		wg.Wait()
		if errors.Is(err, fs.ErrNotExist) {
			return tpl, tplErr
		}
		return data, err
	}
	return s.readFile(ctx, src.project, src.ref, src.path)
}

func (s *session) readFile(ctx context.Context, project, sha, name string) ([]byte, error) {
	data, _, err := s.gl.RepositoryFiles.GetRawFile(project, name, &gitlab.GetRawFileOptions{Ref: new(sha)}, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, &fs.PathError{Op: "open", Path: path.Join(project, name), Err: fs.ErrNotExist}
	case err != nil:
		return nil, fmt.Errorf("read %s of %s: %w", name, project, err)
	}
	return data, nil
}
