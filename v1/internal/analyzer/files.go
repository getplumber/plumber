package analyzer

import (
	"io/fs"
	"slices"
	"strings"
)

func Found(fsys fs.FS, patterns ...string) bool {
	return slices.ContainsFunc(patterns, func(pattern string) bool {
		pattern = strings.TrimPrefix(pattern, "/")
		if dir, ok := strings.CutSuffix(pattern, "/"); ok {
			return Exists(fsys, dir)
		}
		if Exists(fsys, pattern) {
			return true
		}
		matches, err := fs.Glob(fsys, pattern)
		return err == nil && len(matches) > 0
	})
}

func NestedRepository(dir string, entries []fs.DirEntry) bool {
	return dir != "." && slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return e.Name() == ".git" })
}

func Exists(fsys fs.FS, names ...string) bool {
	return slices.ContainsFunc(names, func(name string) bool {
		_, err := fs.Stat(fsys, name)
		return err == nil
	})
}
