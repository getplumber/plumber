package gitlab

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const ConfigPath = ".gitlab-ci.yml"

type unreadFiles struct {
	missing int
	failed  map[string]error
}

func Load(fsys fs.FS, path string) (doc *document.Document, unread unreadFiles, err error) {
	data, err := fs.ReadFile(fsys, path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, unreadFiles{}, fmt.Errorf("read %s: %w", path, err)
	}
	r := &localReader{fsys: fsys, tree: newTree(fsys), files: map[string]*localFile{}, unread: unreadFiles{failed: map[string]error{}}}
	main := r.parse(model.Decode(path, data))
	r.readAll(main)
	includes := r.follow(main, map[string]bool{path: true})
	c, err := model.Build(main.src, includes)
	if err != nil {
		return nil, unreadFiles{}, err
	}
	c.Plumber.Unread = cmp.Or(c.Plumber.Unread, r.tree.problem(path))
	for _, src := range slices.Concat([]model.Source{main.src}, includes) {
		c.Includes = append(c.Includes, src.IncludeEntries()...)
	}
	c.Expand(nil)
	return &document.Document{CI: c}, r.unread, nil
}

type localReader struct {
	fsys   fs.FS
	tree   *tree
	files  map[string]*localFile
	unread unreadFiles
}

type localFile struct {
	src      model.Source
	includes [][]string
}

func (r *localReader) parse(src model.Source) *localFile {
	f := &localFile{src: src}
	for _, inc := range src.LocalPaths() {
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
		errs := make([]error, len(names))
		var wg sync.WaitGroup
		for i, name := range names {
			wg.Go(func() {
				data, err := fs.ReadFile(r.fsys, name)
				if err != nil {
					errs[i] = err
					return
				}
				src := model.Decode(name, data)
				src.Own = true
				next[i] = r.parse(src)
			})
		}
		wg.Wait()
		level = level[:0]
		for i, name := range names {
			if errs[i] != nil && !errors.Is(errs[i], fs.ErrNotExist) && !errors.Is(errs[i], fs.ErrInvalid) {
				r.unread.failed[name] = errs[i]
			}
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
			r.unread.missing++
		}
		for _, name := range paths {
			if seen[name] {
				continue
			}
			seen[name] = true
			inc := r.files[name]
			if inc == nil {
				if r.unread.failed[name] == nil {
					r.unread.missing++
				}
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
	case strings.Contains(local, "*"):
		return r.tree.glob(local)
	}
	return []string{local}
}

func Resolve(p *model.Pipeline, vars map[string]model.Variable) (*document.Document, error) {
	main, err := fs.ReadFile(p.Files, p.ConfigPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", p.ConfigPath, err)
	}
	root := model.Decode(p.ConfigPath, main)
	inputs := root.Inputs()
	own := root.IncludeEntries()
	written := slices.Clone(own)
	var includes []model.Source
	components := map[int]string{}
	included := []model.IncludeEntry{}
	for _, inc := range p.Includes {
		entry := model.NewIncludeEntry(model.Kind(inc.Type), inc.Location, inc.Ref)
		entry.Project = inc.Project
		entry.Plumber.RefFacts = inc.Plumber.RefFacts
		included = append(included, entry)
		if inc.Plumber.Err != nil {
			continue
		}
		src := model.Decode(inc.Plumber.ReportedFile, inc.Plumber.Data)
		src.Own, src.Origin = inc.Plumber.InProject && inc.Type == "local", inc.Plumber.Origin
		inside := src.IncludeEntries()
		written = append(written, inside...)
		if inc.Plumber.InProject {
			maps.Copy(inputs, src.Inputs())
			own = append(own, inside...)
		}
		if inc.Type == componentType {
			components[len(includes)] = included[len(included)-1].Plumber.Path
		}
		includes = append(includes, src)
	}
	for i, path := range components {
		includes[i] = includes[i].Interpolate(inputs[path])
	}
	for i, inc := range p.Includes {
		origin := model.NewIncludeEntry(inc.Plumber.Origin.Kind, inc.Plumber.Origin.Location, inc.Plumber.Origin.Ref)
		origin.Project = inc.Plumber.Origin.Project
		included[i].Plumber.File, included[i].Plumber.Line = origin.WrittenAt(own)
		included[i].Integrity = included[i].IntegrityIn(written)
	}
	c, err := model.Resolve(root, includes, p.Merged)
	if err != nil {
		return nil, err
	}
	c.Includes = included
	c.Expand(vars)
	return &document.Document{CI: c}, nil
}
