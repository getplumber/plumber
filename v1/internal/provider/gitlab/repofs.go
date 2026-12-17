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
	ctx     context.Context
	gl      *gitlab.Client
	project string
	sha     string

	mu    sync.Mutex
	files map[string]*fileRead
}

type fileRead struct {
	once sync.Once
	data []byte
	err  error
}

func newRepoFS(ctx context.Context, gl *gitlab.Client, project, sha string) *repoFS {
	return &repoFS{ctx: ctx, gl: gl, project: project, sha: sha, files: map[string]*fileRead{}}
}

func (r *repoFS) Open(name string) (fs.File, error) {
	data, err := r.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return fstest.MapFS{name: {Data: data}}.Open(name)
}

func (r *repoFS) ReadFile(name string) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	f := r.read(name)
	return f.data, f.err
}

func (r *repoFS) read(name string) *fileRead {
	r.mu.Lock()
	f, ok := r.files[name]
	if !ok {
		f = &fileRead{}
		r.files[name] = f
	}
	r.mu.Unlock()
	f.once.Do(func() { f.data, f.err = readFile(r.ctx, r.gl, r.project, r.sha, name) })
	return f
}

func readFile(ctx context.Context, gl *gitlab.Client, project, sha, name string) ([]byte, error) {
	data, _, err := gl.RepositoryFiles.GetRawFile(project, name, &gitlab.GetRawFileOptions{Ref: new(sha)}, gitlab.WithContext(ctx))
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, &fs.PathError{Op: "open", Path: path.Join(project, name), Err: fs.ErrNotExist}
	case err != nil:
		return nil, fmt.Errorf("read %s of %s: %w", name, project, err)
	}
	return data, nil
}
