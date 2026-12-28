package mise

import (
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type folder struct {
	info fs.FileInfo
	name string
}

type walker struct {
	fsys     fs.FS
	configs  []string
	files    []fs.FileInfo
	links    []string
	followed []folder
	unread   []document.UnreadFile
}

func walk(fsys fs.FS) (configs []string, unread []document.UnreadFile) {
	w := &walker{fsys: fsys}
	w.configs = w.visit(".")
	if len(w.links) > 0 {
		w.files = w.stat(w.configs)
	}
	for len(w.links) > 0 {
		link := w.links[0]
		w.links = w.links[1:]
		w.follow(link)
	}
	slices.Sort(w.configs)
	return w.configs, w.unread
}

func (w *walker) visit(dir string) []string {
	entries, err := fs.ReadDir(w.fsys, dir)
	if err != nil {
		w.notRead(dir, err)
		return nil
	}
	if dir != "." && slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == ".git" }) {
		return nil
	}
	var configs []string
	for _, e := range entries {
		p := path.Join(dir, e.Name())
		switch {
		case e.IsDir():
			if !skipped(e.Name()) {
				configs = append(configs, w.visit(p)...)
			}
		case model.IsConfig(p):
			configs = append(configs, p)
		case e.Type()&fs.ModeSymlink != 0 && !skipped(e.Name()):
			w.links = append(w.links, p)
		}
	}
	return configs
}

func skipped(name string) bool {
	hidden := strings.HasPrefix(name, ".") && !model.IsDir(name)
	return hidden || name == "node_modules" || name == "vendor"
}

func (w *walker) follow(link string) {
	info, err := fs.Stat(w.fsys, link)
	if err != nil {
		w.notRead(link, err)
		return
	}
	target := folder{info: info}
	if model.IsDir(path.Base(link)) {
		target.name = path.Base(link)
	}
	if !info.IsDir() || slices.ContainsFunc(w.followed, target.same) {
		return
	}
	w.followed = append(w.followed, target)
	for _, config := range w.visit(link) {
		files := w.stat([]string{config})
		if len(files) == 1 && slices.ContainsFunc(w.files, func(f fs.FileInfo) bool { return os.SameFile(f, files[0]) }) {
			continue
		}
		w.configs = append(w.configs, config)
		w.files = append(w.files, files...)
	}
}

func (f folder) same(other folder) bool {
	return f.name == other.name && os.SameFile(f.info, other.info)
}

func (w *walker) stat(configs []string) []fs.FileInfo {
	files := make([]fs.FileInfo, 0, len(configs))
	for _, config := range configs {
		if info, err := fs.Stat(w.fsys, config); err == nil {
			files = append(files, info)
		}
	}
	return files
}

func (w *walker) notRead(dir string, err error) {
	if model.IsDir(path.Base(dir)) {
		w.unread = append(w.unread, document.UnreadFile{Path: dir, Err: err})
	}
}
