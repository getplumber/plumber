package gitlab

import (
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer"
)

func glob(fsys fs.FS, pattern string) []string {
	fixed, _, _ := strings.Cut(pattern, "*")
	re := wildcard(pattern)
	var out []string
	_ = fs.WalkDir(fsys, path.Dir(fixed), func(name string, d fs.DirEntry, err error) error { //nolint:errcheck // the function returns no error but SkipDir
		switch {
		case err != nil:
			return fs.SkipDir
		case d.IsDir():
			return enter(fsys, name, pattern)
		case re.MatchString(name):
			out = append(out, name)
		}
		return nil
	})
	slices.Sort(out)
	return out
}

func enter(fsys fs.FS, dir, pattern string) error {
	switch {
	case dir == ".":
		return nil
	case tooDeep(dir, pattern):
		return fs.SkipDir
	case path.Base(dir) == ".git":
		return fs.SkipDir
	case analyzer.Exists(fsys, dir+"/.git"):
		return fs.SkipDir
	}
	return nil
}

func tooDeep(dir, pattern string) bool {
	if strings.Contains(pattern, "**") {
		return false
	}
	return strings.Count(dir, "/") >= strings.Count(pattern, "/")
}

var wildcards = strings.NewReplacer(`\*\*/`, `(.*/)?`, `\*\*`, `.*`, `\*`, `[^/]*`)

func wildcard(pattern string) *regexp.Regexp {
	return regexp.MustCompile("^" + wildcards.Replace(regexp.QuoteMeta(pattern)) + "$")
}
