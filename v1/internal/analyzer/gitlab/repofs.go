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
	r   *reader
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
	return r.r.fetch(r.ctx, source{project: r.r.s.Path, ref: r.r.s.SHA, path: name})
}

type source struct {
	project, ref, path string
	url                string
	component          bool
}

func (r *reader) fetch(ctx context.Context, src source) ([]byte, error) {
	r.mu.Lock()
	read, ok := r.reads[src]
	if !ok {
		read = sync.OnceValues(func() ([]byte, error) { return r.read(ctx, src) })
		r.reads[src] = read
	}
	r.mu.Unlock()
	return read()
}

func (r *reader) read(ctx context.Context, src source) ([]byte, error) {
	switch {
	case src.url != "":
		return r.get(ctx, src.url)
	case src.component:
		var tpl []byte
		var tplErr error
		var wg sync.WaitGroup
		wg.Go(func() { tpl, tplErr = r.readFile(ctx, src.project, src.ref, src.path+"/template.yml") })
		data, err := r.readFile(ctx, src.project, src.ref, src.path+".yml")
		wg.Wait()
		if errors.Is(err, fs.ErrNotExist) {
			return tpl, tplErr
		}
		return data, err
	}
	return r.readFile(ctx, src.project, src.ref, src.path)
}

func (r *reader) readFile(ctx context.Context, project, sha, name string) ([]byte, error) {
	data, _, err := r.s.API.RepositoryFiles.GetRawFile(project, name, &gitlab.GetRawFileOptions{Ref: new(sha)}, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, &fs.PathError{Op: "open", Path: path.Join(project, name), Err: fs.ErrNotExist}
	case err != nil:
		return nil, fmt.Errorf("read %s of %s: %w", name, project, err)
	}
	return data, nil
}
