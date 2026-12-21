package gitlab

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const ConfigPath = ".gitlab-ci.yml"

type Document struct {
	CI          *model.Config     `json:"ci"`
	Project     *model.Project    `json:"project,omitempty"`
	Environment map[string]string `json:"-"`
}

func (d *Document) Problems() []string {
	var out []string
	for _, p := range d.CI.Problems {
		out = append(out, p.String())
	}
	return out
}

func Load(fsys fs.FS, path string) (doc *Document, unread int, err error) {
	data, err := fs.ReadFile(fsys, path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, 0, fmt.Errorf("read %s: %w", path, err)
	}
	r := &localReader{fsys: fsys, files: map[string]*localFile{}}
	main := r.parse(model.Decode(path, data))
	r.readAll(main)
	c, err := model.Build(main.src, r.follow(main, map[string]bool{path: true}))
	if err != nil {
		return nil, 0, err
	}
	c.Expand(nil)
	return &Document{CI: c}, r.unread, nil
}

type localReader struct {
	fsys   fs.FS
	files  map[string]*localFile
	unread int
}

type localFile struct {
	src      model.Source
	includes [][]string
}

func (r *localReader) parse(src model.Source) *localFile {
	f := &localFile{src: src}
	for _, inc := range src.Includes() {
		f.includes = append(f.includes, r.paths(inc))
	}
	return f
}

func (r *localReader) readAll(main *localFile) {
	r.files[main.src.File] = main
	for level := []*localFile{main}; len(level) > 0; {
		var names []string
		for _, f := range level {
			for _, paths := range f.includes {
				for _, name := range paths {
					if _, ok := r.files[name]; !ok {
						r.files[name] = nil
						names = append(names, name)
					}
				}
			}
		}
		next := make([]*localFile, len(names))
		var wg sync.WaitGroup
		for i, name := range names {
			wg.Go(func() {
				if data, err := fs.ReadFile(r.fsys, name); err == nil {
					src := model.Decode(name, data)
					src.Own = true
					next[i] = r.parse(src)
				}
			})
		}
		wg.Wait()
		level = level[:0]
		for i, name := range names {
			if r.files[name] = next[i]; next[i] != nil {
				level = append(level, next[i])
			}
		}
	}
}

func (r *localReader) follow(f *localFile, seen map[string]bool) []model.Source {
	var out []model.Source
	for _, paths := range f.includes {
		if len(paths) == 0 {
			r.unread++
		}
		for _, name := range paths {
			if seen[name] {
				continue
			}
			seen[name] = true
			inc := r.files[name]
			if inc == nil {
				r.unread++
				continue
			}
			out = append(out, r.follow(inc, seen)...)
			out = append(out, inc.src)
		}
	}
	return out
}

func (r *localReader) paths(local string) []string {
	switch {
	case local == "":
		return nil
	case strings.ContainsAny(local, "*?["):
		matches, err := fs.Glob(r.fsys, local)
		if err != nil {
			return nil
		}
		return matches
	}
	return []string{local}
}

func Resolve(p *model.Pipeline, vars map[string]model.Variable) (*Document, error) {
	main, err := fs.ReadFile(p.Files, p.ConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", p.ConfigPath, err)
	}
	var includes []model.Source
	for _, inc := range p.Includes {
		if inc.Err == nil {
			src := model.Decode(inc.File, inc.Data)
			src.Own = inc.Own
			includes = append(includes, src)
		}
	}
	c, err := model.Resolve(model.Decode(p.ConfigPath, main), includes, p.Merged)
	if err != nil {
		return nil, err
	}
	c.Expand(vars)
	return &Document{CI: c}, nil
}
