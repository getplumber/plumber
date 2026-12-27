package mise

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"
	"syscall"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/workspace/pathglob"
	"github.com/getplumber/plumber/v1/internal/workspace/symlink"
)

const maxTaskFiles = 20_000

var (
	errOutside      = errors.New("links outside the repository")
	errTooManyTasks = errors.New("too many task files")
)

type taskReader struct {
	fsys    fs.FS
	limit   int
	visited int
	files   map[string]*taskFile
	scripts map[string][]string
	unread  []document.UnreadFile
}

type taskFile struct {
	tasks []model.Task
	err   error
}

func loadTasks(ctx context.Context, in analyzer.Input, d *document.Document, limit int) error {
	d.GroupProjects()
	d.Tasks = map[string][]document.Task{}
	var globs []string
	for _, p := range d.Projects {
		for _, include := range p.Includes {
			if !include.Unread {
				globs = append(globs, include.Glob)
			}
		}
	}
	slices.Sort(globs)
	globs = slices.Compact(globs)
	refused, err := in.Fetch(ctx, globs)
	if err != nil {
		return err
	}
	r := &taskReader{fsys: in.Files, limit: limit, files: map[string]*taskFile{}, scripts: map[string][]string{}}
	unread := map[string]bool{}
	for _, g := range refused {
		unread[g] = true
	}
	for _, g := range globs {
		if unread[g] {
			continue
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if r.visited > r.limit {
			unread[g] = true
			continue
		}
		d.Tasks[g], err = r.include(g)
		unread[g] = err != nil
	}
	for _, p := range d.Projects {
		for i, include := range p.Includes {
			p.Includes[i].Unread = include.Unread || unread[include.Glob]
		}
		p.Excludes = r.resolved(p.Excludes)
		p.DisablePaths = r.resolved(p.DisablePaths)
	}
	d.Unread = append(d.Unread, r.unread...)
	return nil
}

func (r *taskReader) resolved(globs []string) []string {
	var out []string
	for _, g := range globs {
		out = append(out, g)
		folder, rest := pathglob.Split(g)
		if target, ok := r.resolve(folder); ok && target != path.Clean(folder) {
			out = append(out, pathglob.Join(target, rest))
		}
	}
	return out
}

func (r *taskReader) include(g string) ([]document.Task, error) {
	base, rest := pathglob.Split(g)
	if rest == "" {
		return r.read(base)
	}
	match, err := pathglob.Compile(g)
	if err != nil {
		return nil, err
	}
	folders, endsAnywhere := strings.CutSuffix(g, "**")
	parent, err := pathglob.Compile(strings.TrimSuffix(folders, "/"))
	if err != nil {
		return nil, err
	}
	base = path.Clean(base)
	var found []string
	if rest == "**" {
		found = append(found, base)
	}
	depth := -1
	if !strings.Contains(rest, "**") {
		depth = strings.Count(rest, "/") + 1
	}
	err = r.walk(base, walkOptions{depth: depth, hidden: true}, func(p, _ string, _ fs.FileInfo) error {
		if match.Match(p) || endsAnywhere && parent.Match(p) {
			found = append(found, p)
		}
		return nil
	})
	var out []document.Task
	for _, p := range found {
		tasks, readErr := r.read(p)
		out = append(out, tasks...)
		err = errors.Join(err, readErr)
	}
	return out, err
}

func (r *taskReader) read(p string) ([]document.Task, error) {
	target, ok := r.resolve(p)
	if !ok {
		return nil, errOutside
	}
	info, err := fs.Stat(r.fsys, target)
	if isAbsent(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	found := &taskList{reader: r}
	if info.IsDir() {
		err = r.walk(p, walkOptions{depth: -1}, func(file, target string, info fs.FileInfo) error {
			return found.addFile(file, target, strings.TrimPrefix(file, p+"/"), info)
		})
	} else if isTOML(p) {
		err = found.addTaskFile(p, target)
	}
	return found.tasks, errors.Join(err, found.unread)
}

type taskList struct {
	reader *taskReader
	tasks  []document.Task
	unread error
}

func (l *taskList) addFile(file, target, name string, info fs.FileInfo) error {
	switch {
	case !info.Mode().IsRegular():
		return nil
	case isTOML(file):
		if model.IsConfig(name) || model.IsLocal(name) {
			return nil
		}
		return l.addTaskFile(file, target)
	case info.Mode().Perm()&0o111 == 0 || model.ScriptTask(name) == "":
		return nil
	}
	l.add(file, target, model.Task{Name: model.ScriptTask(name), Alias: l.reader.aliases(target)})
	return nil
}

func (l *taskList) addTaskFile(file, target string) error {
	f := l.reader.taskFile(file, target)
	l.unread = errors.Join(l.unread, f.err)
	for _, t := range f.tasks {
		if err := l.reader.count(); err != nil {
			return err
		}
		l.add(file, target, t)
	}
	return nil
}

func (l *taskList) add(file, target string, t model.Task) {
	l.tasks = append(l.tasks, document.Task{Task: t, Path: file, Target: target})
}

func isTOML(file string) bool {
	return path.Ext(file) == ".toml"
}

func isAbsent(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

func (r *taskReader) count() error {
	r.visited++
	if r.visited > r.limit {
		return errTooManyTasks
	}
	return nil
}

type visitor func(p, target string, info fs.FileInfo) error

type walkOptions struct {
	depth  int
	hidden bool
}

func (r *taskReader) walk(dir string, o walkOptions, visit visitor) error {
	target, ok := r.resolve(dir)
	if !ok {
		return errOutside
	}
	return r.descend(dir, []string{target}, o, visit)
}

func (r *taskReader) descend(dir string, parents []string, o walkOptions, visit visitor) error {
	from := parents[len(parents)-1]
	entries, err := fs.ReadDir(r.fsys, from)
	if isAbsent(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == ".git" || !o.hidden && strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if err := r.count(); err != nil {
			return err
		}
		target, info, ok := r.stat(from, e)
		if !ok {
			continue
		}
		p := path.Join(dir, e.Name())
		if err := visit(p, target, info); err != nil {
			return err
		}
		if !info.IsDir() || o.depth == 1 || slices.Contains(parents, target) {
			continue
		}
		if err := r.descend(p, append(slices.Clone(parents), target), walkOptions{depth: o.depth - 1, hidden: o.hidden}, visit); err != nil {
			return err
		}
	}
	return nil
}

func (r *taskReader) stat(folder string, e fs.DirEntry) (target string, info fs.FileInfo, ok bool) {
	target = path.Join(folder, e.Name())
	var err error
	if e.Type()&fs.ModeSymlink == 0 {
		info, err = e.Info()
		return target, info, err == nil
	}
	if target, ok = r.resolve(target); !ok {
		return "", nil, false
	}
	info, err = fs.Stat(r.fsys, target)
	return target, info, err == nil
}

func (r *taskReader) resolve(p string) (string, bool) {
	return symlink.Resolve(p, func(name string) (string, bool) {
		target, err := fs.ReadLink(r.fsys, name)
		return target, err == nil
	})
}

func (r *taskReader) taskFile(p, target string) *taskFile {
	if f := r.files[target]; f != nil {
		return f
	}
	f := &taskFile{}
	parsed, err := parse(r.fsys, target, model.ParseTaskFile)
	if err != nil {
		f.err = err
		r.unread = append(r.unread, document.UnreadFile{Path: p, Err: err})
	} else {
		f.tasks = parsed.Tasks
	}
	r.files[target] = f
	return f
}

func (r *taskReader) aliases(target string) []string {
	aliases, ok := r.scripts[target]
	if ok {
		return aliases
	}
	if data, err := readFile(r.fsys, target); err == nil {
		aliases = model.ScriptAliases(data)
	}
	r.scripts[target] = aliases
	return aliases
}
