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

const (
	maxFolders       = 100
	maxPublicFolders = 10
)

var errTooManyFolders = errors.New("too many folders to list")

type repoFS struct {
	ctx     context.Context
	r       *reader
	project string
	ref     string

	mu     *sync.Mutex
	listed map[string]func() ([]fs.DirEntry, error)
}

func (r *reader) repository(ctx context.Context, project, ref string) repoFS {
	return repoFS{ctx: ctx, r: r, project: project, ref: ref, mu: &sync.Mutex{}, listed: map[string]func() ([]fs.DirEntry, error){}}
}

func notOpened(name string, err error) error {
	return &fs.PathError{Op: "open", Path: name, Err: err}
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
		return nil, notOpened(name, fs.ErrInvalid)
	}
	return r.r.fetch(r.ctx, source{project: r.project, ref: r.ref, path: name})
}

func (r repoFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if !fs.ValidPath(name) {
		return nil, notOpened(name, fs.ErrInvalid)
	}
	r.mu.Lock()
	list, ok := r.listed[name]
	if !ok {
		if len(r.listed) == r.maxFolders() {
			r.mu.Unlock()
			return nil, errTooManyFolders
		}
		list = sync.OnceValues(func() ([]fs.DirEntry, error) { return r.list(name) })
		r.listed[name] = list
	}
	r.mu.Unlock()
	return list()
}

func (r repoFS) maxFolders() int {
	if r.r.s.Anonymous {
		return maxPublicFolders
	}
	return maxFolders
}

func (r repoFS) list(name string) ([]fs.DirEntry, error) {
	opt := &gitlab.ListTreeOptions{Ref: new(r.ref), PerPage: perPage}
	if name != "." {
		opt.Path = new(name)
	}
	nodes, err := collect(func(p gitlab.PaginationOptionFunc) ([]*gitlab.TreeNode, *gitlab.Response, error) {
		return r.r.s.API.Repositories.ListTree(r.project, opt, gitlab.WithContext(r.ctx), p)
	})
	switch {
	case errors.Is(err, gitlab.ErrNotFound):
		return nil, notOpened(name, fs.ErrNotExist)
	case err != nil:
		return nil, fmt.Errorf("list %s of %s: %w", name, r.project, err)
	}
	entries := fstest.MapFS{}
	for _, n := range nodes {
		file := &fstest.MapFile{}
		if n.Type == "tree" {
			file.Mode = fs.ModeDir
		}
		entries[n.Name] = file
	}
	return entries.ReadDir(".")
}

type urlFS struct {
	ctx context.Context
	r   *reader
	url string
}

func (u urlFS) Open(name string) (fs.File, error) {
	data, err := u.ReadFile(name)
	if err != nil {
		return nil, err
	}
	return fstest.MapFS{name: {Data: data}}.Open(name)
}

func (u urlFS) ReadFile(name string) ([]byte, error) {
	if name != ConfigPath {
		return nil, notOpened(name, fs.ErrNotExist)
	}
	return u.r.fetch(u.ctx, source{url: u.url})
}

type source struct {
	project, ref, path string
	url                string
	component          bool
	name               string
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
