package mise

import (
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/gobwas/glob"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type folder struct {
	info fs.FileInfo
	name string
}

type walker struct {
	fsys     fs.FS
	files    []string
	infos    []fs.FileInfo
	links    []string
	linked   []string
	followed []folder
	unread   []document.UnreadFile
}

func walk(fsys fs.FS) (files, linked []string, unread []document.UnreadFile) {
	w := &walker{fsys: fsys}
	w.files = w.visit(".")
	if len(w.links) > 0 {
		w.infos = w.stat(w.files)
	}
	for len(w.links) > 0 {
		link := w.links[0]
		w.links = w.links[1:]
		w.follow(link)
	}
	slices.Sort(w.files)
	return w.files, w.linked, w.unread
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
	var files []string
	for _, e := range entries {
		p := path.Join(dir, e.Name())
		if e.Type()&fs.ModeSymlink != 0 && (model.IsFile(p) || model.IsLockfile(p) || model.IsDir(e.Name())) {
			w.linked = append(w.linked, glob.QuoteMeta(p))
		}
		switch {
		case e.IsDir():
			if !skipped(e.Name()) {
				files = append(files, w.visit(p)...)
			}
		case model.IsFile(p):
			files = append(files, p)
		case e.Type()&fs.ModeSymlink != 0 && !skipped(e.Name()):
			w.links = append(w.links, p)
		}
	}
	return files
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
	for _, file := range w.visit(link) {
		infos := w.stat([]string{file})
		if len(infos) == 1 && slices.ContainsFunc(w.infos, func(f fs.FileInfo) bool { return os.SameFile(f, infos[0]) }) {
			continue
		}
		w.files = append(w.files, file)
		w.infos = append(w.infos, infos...)
	}
}

func (f folder) same(other folder) bool {
	return f.name == other.name && os.SameFile(f.info, other.info)
}

func (w *walker) stat(files []string) []fs.FileInfo {
	infos := make([]fs.FileInfo, 0, len(files))
	for _, file := range files {
		if info, err := fs.Stat(w.fsys, file); err == nil {
			infos = append(infos, info)
		}
	}
	return infos
}

func (w *walker) notRead(dir string, err error) {
	if model.IsDir(path.Base(dir)) {
		w.unread = append(w.unread, document.UnreadFile{Path: dir, Err: err})
	}
}
