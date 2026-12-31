package gitlab

import (
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/gitlab/model"
)

const maxWildcardNames = 10_000_000

const tooManyWildcardNames = "the includes with a wildcard are compared with more than 10000000 names of files and folders"

type tree struct {
	fsys fs.FS

	mu    sync.Mutex
	read  map[string]folder
	found map[string][]string
	left  int

	failed map[string]error
}

type folder struct {
	files   []string
	folders []string
}

func newTree(fsys fs.FS) *tree {
	return &tree{fsys: fsys, read: map[string]folder{}, found: map[string][]string{}, left: maxWildcardNames, failed: map[string]error{}}
}

func (t *tree) glob(pattern string) []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	names, ok := t.found[pattern]
	if !ok {
		names = t.match(pattern)
		t.found[pattern] = names
	}
	return names
}

func (t *tree) match(pattern string) []string {
	fixed, _, _ := strings.Cut(pattern, "*")
	re := wildcard(pattern)
	var out []string
	t.walk(path.Dir(fixed), pattern, func(name string) {
		if re.MatchString(name) {
			out = append(out, name)
		}
	})
	slices.Sort(out)
	return out
}

func (t *tree) walk(dir, pattern string, yield func(name string)) {
	if dir != "." && tooDeep(dir, pattern) {
		return
	}
	in := t.folder(dir)
	for _, name := range in.files {
		yield(name)
	}
	for _, name := range in.folders {
		t.walk(name, pattern, yield)
	}
}

func (t *tree) folder(dir string) folder {
	in, ok := t.read[dir]
	if !ok {
		var err error
		if in, err = readFolder(t.fsys, dir); err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, fs.ErrInvalid) {
			t.failed[dir] = err
		}
		t.read[dir] = in
	}
	t.left -= 1 + len(in.files) + len(in.folders)
	if t.left < 0 {
		return folder{}
	}
	return in
}

func readFolder(fsys fs.FS, dir string) (folder, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil || analyzer.NestedRepository(dir, entries) || path.Base(dir) == ".git" {
		return folder{}, err
	}
	var in folder
	for _, e := range entries {
		if name := path.Join(dir, e.Name()); e.IsDir() {
			in.folders = append(in.folders, name)
		} else {
			in.files = append(in.files, name)
		}
	}
	return in, nil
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

func (t *tree) problem(file string) *model.Problem {
	if t.left >= 0 {
		return nil
	}
	return &model.Problem{File: file, Message: tooManyWildcardNames}
}
