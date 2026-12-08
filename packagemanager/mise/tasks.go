package mise

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/gobwas/glob"
	"github.com/pelletier/go-toml/v2"

	"github.com/getplumber/plumber/internal/ir"
)

// defaultTaskDirs are the directories, relative to a config root, mise
// reads file tasks and TOML task files from when no config of that root
// sets task_config.includes.
var defaultTaskDirs = []string{"mise-tasks", ".mise-tasks", ".mise/tasks", ".config/mise/tasks", "mise/tasks"}

// remoteIncludePrefixes mark task includes mise fetches from elsewhere,
// which Plumber cannot read from the checkout.
var remoteIncludePrefixes = []string{"git::", "oci::", "zip::"}

// scriptExtensions are the extensions mise drops from a file task's name
// (compared case-insensitively). Any other extension stays in the name.
var scriptExtensions = map[string]bool{
	".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ksh": true, ".nu": true,
	".js": true, ".mjs": true, ".cjs": true, ".ts": true,
	".py": true, ".rb": true, ".pl": true, ".php": true, ".lua": true,
	".ps1": true, ".bat": true, ".cmd": true,
}

// maxTaskFiles bounds the files and directories the task walk visits in
// one scan. The repository is not trusted: past the cap, the include
// being read counts as unread, so the check fails closed.
var maxTaskFiles = 20000

var (
	// headerRe matches a `#MISE` header line of a file task. The marker can
	// be #, // or ::, and the keyword can be bracketed (`# [MISE]`).
	headerRe = regexp.MustCompile(`^\s*(?:#|//|::)\s*(?:MISE|\[MISE\])\s+(\S.*)$`)
	// configRootRe matches the `{{ config_root }}` template, which is the
	// project directory and so can be resolved statically.
	configRootRe = regexp.MustCompile(`\{\{\s*config_root\s*\}\}`)

	errTaskBudget = errors.New("too many task files")
)

// projectTasks is what one project directory declares itself, from the
// configs mise loads by default (not the mise.<env>.toml ones).
type projectTasks struct {
	path         string // the config the project's findings point at
	pathLocal    bool   // path is a *.local.toml, kept until a shared config shows up
	tasks        []ir.MiseTask
	includes     []string
	hasIncludes  bool
	disablePaths []string // [settings] task.disable_paths, repository paths
	skip         []string // [settings] task.skip, task names
}

// addConfig records the tasks, includes and task settings of one config
// of the project. dir is the project directory.
func (p *projectTasks) addConfig(rel, dir string, local bool, doc map[string]any) {
	if p.path == "" || (p.pathLocal && !local) {
		p.path, p.pathLocal = rel, local
	}
	if table, ok := doc["tasks"].(map[string]any); ok {
		p.tasks = append(p.tasks, tomlTasks(table, rel)...)
	}
	if settings, ok := doc["settings"].(map[string]any); ok {
		for _, v := range settingValues(settings, "task.disable_paths") {
			for _, s := range stringList(v) {
				if !strings.HasPrefix(s, "/") && !strings.HasPrefix(s, "~") {
					p.disablePaths = append(p.disablePaths, path.Join(dir, s))
				}
			}
		}
		for _, v := range settingValues(settings, "task.skip") {
			p.skip = append(p.skip, stringList(v)...)
		}
	}
	cfg, ok := doc["task_config"].(map[string]any)
	if !ok {
		return
	}
	inc, ok := cfg["includes"].([]any)
	if !ok {
		return
	}
	p.hasIncludes = true
	for _, e := range inc {
		if s, ok := e.(string); ok {
			p.includes = append(p.includes, s)
		}
	}
}

// tomlTasks reads the tasks of a [tasks] table or of a TOML task file:
// each key is a task; a table may set alias (a string or a list).
func tomlTasks(table map[string]any, source string) []ir.MiseTask {
	var out []ir.MiseTask
	for name, v := range table {
		t := ir.MiseTask{Name: name, Source: source}
		if m, ok := v.(map[string]any); ok {
			t.Aliases = stringList(m["alias"])
		}
		out = append(out, t)
	}
	return out
}

func stringList(v any) []string {
	switch val := v.(type) {
	case string:
		return []string{val}
	case []any:
		var out []string
		for _, e := range val {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// taskCollector reads task directories and files for one scan. It keeps
// every read inside the repository, reads each file once, and stops at
// maxTaskFiles.
type taskCollector struct {
	fsys       FS
	unreadable unreadableSet
	visited    int
	// files caches what a file declares, by its resolved path: a TOML
	// task file's tasks (Source unset), or a file task's aliases.
	tomlCache  map[string][]ir.MiseTask
	aliasCache map[string][]string
}

// collectProjects returns one entry per project directory: the tasks
// mise offers there, its own and those of every parent directory's
// configs (mise makes a parent's tasks available in its subdirectories),
// and the includes Plumber could not read. A directory whose config, or a
// parent's config, cannot be read is left out: what it declares is
// unknown (only possible under exemptPaths: otherwise the unreadable file
// stops the run). A TOML task file that cannot be read is added to
// unreadable, which stops the run too.
func collectProjects(fsys FS, own map[string]*projectTasks, unknown map[string]bool, unreadable unreadableSet) []ir.MiseProject {
	c := &taskCollector{fsys: fsys, unreadable: unreadable, tomlCache: map[string][]ir.MiseTask{}, aliasCache: map[string][]string{}}

	dirs := make([]string, 0, len(own))
	for d := range own {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	type resolved struct {
		tasks  []ir.MiseTask
		unread []string
	}
	byDir := map[string]resolved{}
	for _, d := range dirs {
		p := own[d]
		r := resolved{tasks: append([]ir.MiseTask(nil), p.tasks...)}
		includes := defaultTaskDirs
		if p.hasIncludes {
			includes = p.includes
		}
		seen := map[string]bool{} // resolved include targets already read
		for _, inc := range includes {
			tasks, unread := c.includeTasks(d, inc, seen)
			r.tasks = append(r.tasks, tasks...)
			if unread && !slices.Contains(r.unread, inc) {
				r.unread = append(r.unread, inc)
			}
		}
		byDir[d] = r
	}

	var out []ir.MiseProject
	for _, d := range dirs {
		if underAny(d, unknown) {
			continue
		}
		var disabled, skip []string
		for _, a := range dirs {
			if isAncestorOrSelf(a, d) {
				disabled = append(disabled, own[a].disablePaths...)
				skip = append(skip, own[a].skip...)
			}
		}
		proj := ir.MiseProject{Dir: d, Path: own[d].path}
		for _, a := range dirs {
			if !isAncestorOrSelf(a, d) {
				continue
			}
			for _, t := range byDir[a].tasks {
				if !taskDropped(t, disabled, skip) {
					proj.Tasks = append(proj.Tasks, t)
				}
			}
			proj.UnreadIncludes = append(proj.UnreadIncludes, byDir[a].unread...)
		}
		sort.SliceStable(proj.Tasks, func(i, j int) bool {
			if proj.Tasks[i].Name != proj.Tasks[j].Name {
				return proj.Tasks[i].Name < proj.Tasks[j].Name
			}
			return proj.Tasks[i].Source < proj.Tasks[j].Source
		})
		out = append(out, proj)
	}
	return out
}

// taskDropped reports whether task.skip names the task or
// task.disable_paths holds the file that declares it.
func taskDropped(t ir.MiseTask, disabled, skip []string) bool {
	for _, s := range skip {
		if s == t.Name {
			return true
		}
	}
	for _, d := range disabled {
		if isAncestorOrSelf(d, t.Source) {
			return true
		}
	}
	return false
}

// isAncestorOrSelf reports whether directory a is d or one of its
// parents ("" is the repository root).
func isAncestorOrSelf(a, d string) bool {
	return a == "" || a == d || strings.HasPrefix(d, a+"/")
}

// underAny reports whether d is, or is under, one of dirs.
func underAny(d string, dirs map[string]bool) bool {
	for u := range dirs {
		if isAncestorOrSelf(u, d) {
			return true
		}
	}
	return false
}

// includeTasks reads one task_config.includes entry (or default task
// directory) of the config root dir. unread is true when the entry cannot
// be read from the checkout: a remote include, a template other than
// `{{ config_root }}`, a path outside the repository, a bad glob, or more
// files than maxTaskFiles. A path that does not exist declares nothing.
// seen holds the resolved targets the project already read.
func (c *taskCollector) includeTasks(dir, inc string, seen map[string]bool) (tasks []ir.MiseTask, unread bool) {
	rel := configRootRe.ReplaceAllString(inc, ".")
	if strings.Contains(rel, "{{") || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "~") {
		return nil, true
	}
	for _, p := range remoteIncludePrefixes {
		if strings.HasPrefix(rel, p) {
			return nil, true
		}
	}
	repoPath := path.Join(dir, rel)
	if repoPath == ".." || strings.HasPrefix(repoPath, "../") {
		return nil, true
	}
	matches := []string{repoPath}
	if strings.ContainsAny(rel, "*?[{") {
		var err error
		if matches, err = c.globMatches(repoPath); err != nil {
			return nil, true
		}
	}
	for _, m := range matches {
		got, err := c.pathTasks(m, seen)
		// Tasks found before an error (the file cap) are real; the rest of
		// the include is not read, so it counts as unread.
		tasks = append(tasks, got...)
		if err != nil {
			return tasks, true
		}
	}
	return tasks, false
}

// globMatches returns the repository paths matching pattern, a
// repository path glob where `*` stays within a directory and `**`
// crosses directories, as mise reads include globs.
func (c *taskCollector) globMatches(pattern string) ([]string, error) {
	g, err := glob.Compile(pattern, '/')
	if err != nil {
		return nil, err
	}
	base := pattern
	if i := strings.IndexAny(pattern, "*?[{"); i >= 0 {
		base = path.Dir(pattern[:i+1])
	}
	if base == "." {
		base = ""
	}
	// Without `**`, a match is exactly as deep as the pattern: the walk
	// stops there instead of visiting the whole tree under base.
	depth := -1
	if !strings.Contains(pattern, "**") {
		depth = strings.Count(pattern, "/") - strings.Count(base, "/")
		if base == "" {
			depth++
		}
	}
	var out []string
	err = c.walk(base, depth, func(repoPath string, isDir bool) error {
		if g.Match(repoPath) {
			out = append(out, repoPath)
		}
		return nil
	})
	return out, err
}

// pathTasks reads a task directory or a TOML task file at repoPath. A
// path with nothing at it declares nothing; one that resolves outside the
// repository is an error, so the include counts as unread.
func (c *taskCollector) pathTasks(repoPath string, seen map[string]bool) ([]ir.MiseTask, error) {
	if _, err := c.fsys.Lstat(fsName(repoPath)); err != nil {
		// ENOTDIR: a path under a file, nothing there either (the remote
		// FS answers not-exist for it).
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			return nil, nil // nothing there: no task
		}
		// A path under a link out of the repository (a remote read cannot
		// look past it) or a directory that cannot be read: unread.
		return nil, err
	}
	real, err := c.fsys.Resolve(fsName(repoPath))
	if err != nil {
		return nil, err
	}
	if seen[real] {
		return nil, nil
	}
	seen[real] = true
	info, err := fs.Stat(c.fsys, real)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return c.dirTasks(repoPath)
	}
	if strings.HasSuffix(repoPath, ".toml") {
		return c.taskFileTasks(repoPath, real), nil
	}
	return nil, nil
}

// walk visits every entry under the repository directory base, depth
// first, following a symlinked directory only when it resolves inside the
// repository and was not visited yet. Hidden entries are skipped. maxDepth
// bounds how many levels below base are visited (-1: no bound). It stops
// with errTaskBudget past maxTaskFiles.
func (c *taskCollector) walk(base string, maxDepth int, visit func(repoPath string, isDir bool) error) error {
	realBase, err := c.fsys.Resolve(fsName(base))
	if err != nil {
		return nil //nolint:nilerr // nothing (readable) there
	}
	visitedDirs := map[string]bool{realBase: true}
	var rec func(repoDir, realDir string, depth int) error
	rec = func(repoDir, realDir string, depth int) error {
		if maxDepth >= 0 && depth > maxDepth {
			return nil
		}
		entries, err := fs.ReadDir(c.fsys, realDir)
		if err != nil {
			return nil //nolint:nilerr // an unreadable directory declares no task
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".") {
				continue
			}
			c.visited++
			if c.visited > maxTaskFiles {
				return errTaskBudget
			}
			repoPath := path.Join(repoDir, e.Name())
			real, err := c.fsys.Resolve(repoPath)
			if err != nil {
				continue // broken, or out of the repository
			}
			info, err := fs.Stat(c.fsys, real)
			if err != nil {
				continue
			}
			if err := visit(repoPath, info.IsDir()); err != nil {
				return err
			}
			if info.IsDir() && !visitedDirs[real] {
				visitedDirs[real] = true
				if err := rec(repoPath, real, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return rec(base, realBase, 1)
}

// dirTasks reads a task directory: each executable file is a file task
// named by its path below the directory (`db/migrate.sh` is `db:migrate`,
// `test/_default` is `test`), each *.toml file is a TOML task file.
func (c *taskCollector) dirTasks(dir string) ([]ir.MiseTask, error) {
	var out []ir.MiseTask
	err := c.walk(dir, -1, func(repoPath string, isDir bool) error {
		if isDir {
			return nil
		}
		real, err := c.fsys.Resolve(repoPath)
		if err != nil {
			return nil //nolint:nilerr // checked by walk
		}
		if strings.HasSuffix(repoPath, ".toml") {
			out = append(out, c.taskFileTasks(repoPath, real)...)
			return nil
		}
		sub := strings.TrimPrefix(repoPath, dir+"/")
		if dir == "" {
			sub = repoPath
		}
		if t, ok := c.fileTask(repoPath, real, sub); ok {
			out = append(out, t)
		}
		return nil
	})
	return out, err
}

// taskFileTasks reads a TOML task file. One that cannot be parsed is
// added to the scan's unreadable files, which stops the run.
func (c *taskCollector) taskFileTasks(repoPath, real string) []ir.MiseTask {
	cached, ok := c.tomlCache[real]
	if !ok {
		doc, err := readTOML(c.fsys, repoPath)
		if err != nil {
			c.unreadable.add(repoPath, err)
			c.tomlCache[real] = nil
			return nil
		}
		cached = tomlTasks(doc, "")
		c.tomlCache[real] = cached
	}
	out := make([]ir.MiseTask, len(cached))
	for i, t := range cached {
		t.Source = repoPath
		out[i] = t
	}
	return out
}

// fileTask returns the task of one file of a task directory, when mise
// would load it: a regular, executable file.
func (c *taskCollector) fileTask(repoPath, real, sub string) (ir.MiseTask, bool) {
	info, err := fs.Stat(c.fsys, real)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return ir.MiseTask{}, false
	}
	name := sub
	if ext := path.Ext(name); scriptExtensions[strings.ToLower(ext)] {
		name = strings.TrimSuffix(name, ext)
	}
	if path.Base(name) == "_default" {
		name = path.Dir(name)
		if name == "." {
			return ir.MiseTask{}, false
		}
	}
	aliases, ok := c.aliasCache[real]
	if !ok {
		aliases = headerAliases(c.fsys, repoPath)
		c.aliasCache[real] = aliases
	}
	return ir.MiseTask{Name: strings.ReplaceAll(name, "/", ":"), Aliases: aliases, Source: repoPath}, true
}

// headerAliases reads the alias of a file task's `#MISE alias=...`
// header lines. Each header line holds TOML.
func headerAliases(fsys FS, name string) []string {
	data, err := readFile(fsys, name)
	if err != nil {
		return nil
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		m := headerRe.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		kv := map[string]any{}
		if toml.Unmarshal([]byte(m[1]), &kv) != nil {
			continue
		}
		out = append(out, stringList(kv["alias"])...)
	}
	return out
}

// fsName is the FS name of a repository path, where "" is the root.
func fsName(repoPath string) string {
	if repoPath == "" {
		return "."
	}
	return repoPath
}
