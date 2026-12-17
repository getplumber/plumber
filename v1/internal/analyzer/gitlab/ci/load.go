package ci

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/ci/model"
	providergitlab "github.com/getplumber/plumber/v1/internal/provider/gitlab"
)

const ConfigPath = ".gitlab-ci.yml"

type Document struct {
	CI *model.Config `json:"ci"`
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
	r := &localReader{fsys: fsys, seen: map[string]bool{path: true}}
	r.follow(data)
	c, err := model.Build(model.Source{File: path, Data: data}, r.includes)
	if err != nil {
		return nil, 0, err
	}
	c.Expand(nil)
	return &Document{CI: c}, r.unread, nil
}

type localReader struct {
	fsys     fs.FS
	seen     map[string]bool
	includes []model.Source
	unread   int
}

func (r *localReader) follow(data []byte) {
	for _, inc := range model.Includes(data) {
		files := r.files(inc)
		if len(files) == 0 {
			r.unread++
		}
		for _, name := range files {
			if r.seen[name] {
				continue
			}
			r.seen[name] = true
			data, err := fs.ReadFile(r.fsys, name)
			if err != nil {
				r.unread++
				continue
			}
			r.follow(data)
			r.includes = append(r.includes, model.Source{File: name, Data: data})
		}
	}
}

func (r *localReader) files(inc model.Include) []string {
	switch {
	case inc.Local == "":
		return nil
	case strings.ContainsAny(inc.Local, "*?["):
		matches, err := fs.Glob(r.fsys, inc.Local)
		if err != nil {
			return nil
		}
		return matches
	}
	return []string{inc.Local}
}

func Resolve(p *providergitlab.Pipeline) (*Document, error) {
	main, err := fs.ReadFile(p.Files, p.ConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", p.ConfigPath, err)
	}
	var includes []model.Source
	for _, inc := range p.Includes {
		if inc.Err == nil {
			includes = append(includes, model.Source{File: inc.File, Data: inc.Data})
		}
	}
	c, err := model.Resolve(model.Source{File: p.ConfigPath, Data: main}, includes, p.Merged)
	if err != nil {
		return nil, err
	}
	vars := make(map[string]model.Variable, len(p.Variables))
	for k, v := range p.Variables {
		vars[k] = model.Variable(v)
	}
	c.Expand(vars)
	return &Document{CI: c}, nil
}
