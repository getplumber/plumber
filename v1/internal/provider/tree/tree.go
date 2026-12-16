package tree

import (
	"io/fs"
	"sync"
	"testing/fstest"
)

type Fetch func(name string) ([]byte, error)

type FS struct {
	mu      sync.Mutex
	files   fstest.MapFS
	loaded  map[string]bool
	fetch   Fetch
	fetched []string
}

func New(paths []string, fetch Fetch) *FS {
	files := fstest.MapFS{}
	for _, p := range paths {
		files[p] = &fstest.MapFile{}
	}
	return &FS{files: files, loaded: map[string]bool{}, fetch: fetch}
}

func (t *FS) Open(name string) (fs.File, error) {
	info, err := fs.Stat(t.files, name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if err := t.load(name); err != nil {
			return nil, &fs.PathError{Op: "open", Path: name, Err: err}
		}
	}
	return t.files.Open(name)
}

func (t *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	return fs.ReadDir(t.files, name)
}

func (t *FS) load(name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.loaded[name] {
		return nil
	}
	data, err := t.fetch(name)
	if err != nil {
		return err
	}
	t.files[name] = &fstest.MapFile{Data: data}
	t.loaded[name] = true
	t.fetched = append(t.fetched, name)
	return nil
}

func (t *FS) Fetched() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.fetched
}

func (t *FS) Stat(name string) (fs.FileInfo, error) {
	return fs.Stat(t.files, name)
}
