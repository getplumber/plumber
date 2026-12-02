// Package mise reads the mise files of a repository (mise configs,
// mise.lock files and .tool-versions) into the ir.MiseScan the
// mise-en-place policies read. It parses files only and
// never runs mise: a config can run code through templates, hooks and
// plugins, and Plumber holds the policy outside the repository.
package mise

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/gobwas/glob"
	"github.com/pelletier/go-toml/v2"

	"github.com/getplumber/plumber/internal/ir"
)

// maxFileBytes bounds one mise file read. The files come from the
// analyzed repository, so their size is not trusted.
const maxFileBytes = 2 << 20

// skippedDirs are never walked: VCS metadata and vendored dependencies,
// whose mise files belong to someone else.
var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
}

// keptHiddenDirs are the hidden directories mise reads config from. Every
// other hidden directory is skipped.
var keptHiddenDirs = map[string]bool{
	".config": true,
	".mise":   true,
}

var (
	// miseFileRe matches mise.toml, .mise.toml and mise.<env>.toml.
	miseFileRe = regexp.MustCompile(`^\.?mise(?:\.([^.]+))?\.toml$`)
	// configFileRe matches config.toml and config.<env>.toml inside a mise
	// directory (mise/, .mise/, .config/mise/).
	configFileRe = regexp.MustCompile(`^config(?:\.([^.]+))?\.toml$`)
	// toolKeyOptionsRe strips the bracketed options of a tool key
	// ("tool[opt=value]").
	toolKeyOptionsRe = regexp.MustCompile(`\[[^\]]*\]$`)
)

// configFile is a mise config found by the walk.
type configFile struct {
	rel      string // path relative to the root, slash separated
	lockDir  string // directory of its lockfile, relative to the root
	env      string // "" or the <env> of mise.<env>.toml
	projDir  string // the project directory the config belongs to
	isRootFS bool   // the config belongs to the repository root project
	local    bool   // a *.local.toml file
}

// Options says what Scan reads and which failures it reports.
type Options struct {
	// ExemptPaths holds one list of repository path globs (`/`
	// separator) per configuration the scan is read for: one for a plain
	// run, one per policy in platform mode. A path is exempt only when
	// every list matches it, since each configuration is evaluated over
	// this one scan. A file under an exempt path that cannot be read does
	// not fail the scan, unless a checked config pairs with it, and a local
	// config there is not listed.
	ExemptPaths [][]string
	// ToolVersions reads .tool-versions files. Only the lockfile check
	// uses them; with it off they are never opened.
	ToolVersions bool
	// Lockfiles reads the lockfile each config pairs with. The versions
	// check reads configs only, so with it alone no lockfile is opened and
	// an unreadable one does not stop the run.
	Lockfiles bool
	// Tracked returns the paths, among those given, that git tracks. A
	// mise local config (*.local.toml) is personal unless committed, so
	// one that is not tracked is neither read nor listed. Nil treats every
	// path as tracked.
	Tracked func(paths []string) []string
	// Tasks reads the tasks of every mise project: task directories,
	// TOML task files and includes. Only the tasks check uses them; with
	// it off they are never opened, so an unreadable task file does not
	// stop the run.
	Tasks bool
}

// UnreadableFile is a mise file that exists but could not be read or
// parsed.
type UnreadableFile struct {
	// Path is the file, relative to the repository root.
	Path string
	// Reason says why it could not be read.
	Reason string
}

// ReadError lists every mise file Scan could not read. Plumber cannot
// tell what such a file pins, so the run stops instead of passing it.
type ReadError struct {
	Files []UnreadableFile
}

// Error lists one file per line. Paths and reasons come from the analyzed
// repository (a file name may hold a newline or an escape sequence), so
// control characters are escaped: a crafted name cannot add a line to the
// message or drive the terminal.
func (e *ReadError) Error() string {
	var b strings.Builder
	b.WriteString("cannot read the mise files below; fix them or list their paths in mise.exemptPaths:")
	for _, f := range e.Files {
		fmt.Fprintf(&b, "\n  - %s: %s", escapeControl(f.Path), escapeControl(f.Reason))
	}
	return b.String()
}

// escapeControl writes each control character of s as a Go escape
// (\n, \x1b, ...) and keeps every other character as is.
func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// unreadableSet records the files that failed, keyed by path.
type unreadableSet map[string]string

func (u unreadableSet) add(rel string, err error) {
	if _, seen := u[rel]; seen {
		return
	}
	u[rel] = reason(err)
}

// reason is err without the absolute path an *fs.PathError carries: the
// report names the file by its repository path.
func reason(err error) string {
	if pe, ok := errors.AsType[*fs.PathError](err); ok {
		return pe.Err.Error()
	}
	return err.Error()
}

// FS is the repository tree Scan reads: names are slash paths relative to
// the repository root, "." being the root. DirFS reads a checkout; a
// remote repository is read through a tree listing (internal/repofs).
type FS interface {
	fs.FS
	// Lstat describes name without following a final symlink.
	Lstat(name string) (fs.FileInfo, error)
	// Resolve returns name with every symlink of its path resolved (the
	// file itself or any directory above it), when that stays inside the
	// repository. A name with nothing at it keeps its not-exist error; a
	// broken link or a path that resolves out of the repository is an
	// error that is not not-exist, so the file counts as unreadable.
	Resolve(name string) (string, error)
}

// DirFS returns the FS of the checkout at root.
func DirFS(root string) FS {
	return dirFS{root: root, fsys: os.DirFS(root)}
}

type dirFS struct {
	root string
	fsys fs.FS
}

func (d dirFS) Open(name string) (fs.File, error) { return d.fsys.Open(name) }

func (d dirFS) Lstat(name string) (fs.FileInfo, error) {
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: fs.ErrInvalid}
	}
	return os.Lstat(filepath.Join(d.root, filepath.FromSlash(name)))
}

func (d dirFS) Resolve(name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "resolve", Path: name, Err: fs.ErrInvalid}
	}
	return resolveInRepo(d.root, filepath.Join(d.root, filepath.FromSlash(name)))
}

// lockFileRe matches mise.lock and mise.<env>.lock.
var lockFileRe = regexp.MustCompile(`^mise(?:\.[^.]+)?\.lock$`)

// skipDir reports whether Scan leaves the directory named name out of
// its walk: VCS metadata, vendored dependencies and every hidden
// directory mise does not read config from.
func skipDir(name string) bool {
	return skippedDirs[name] || (strings.HasPrefix(name, ".") && !keptHiddenDirs[name])
}

// Wanted reports whether Scan with these options is likely to read the
// file at the repository path p (slash separated) with the given mode: a
// mise config or local config, a lockfile or .tool-versions when they are
// read, a file of a default task directory when tasks are, or a symlink
// (resolving a path reads it), outside the directories the walk skips. A
// remote read fetches these up front; any other file Scan reaches (a task
// include, a link the walk follows into a skipped directory) is fetched
// in a later round.
func (o Options) Wanted(p string, mode fs.FileMode) bool {
	dirs := strings.Split(p, "/")
	for _, d := range dirs[:len(dirs)-1] {
		if skipDir(d) {
			return false
		}
	}
	if mode&fs.ModeSymlink != 0 {
		return true
	}
	if !mode.IsRegular() {
		return false
	}
	base := path.Base(p)
	switch {
	case base == ".tool-versions":
		return o.ToolVersions
	case lockFileRe.MatchString(base):
		return o.Lockfiles
	case isLocalConfig(p):
		return true
	}
	if _, ok := classify(p); ok {
		return true
	}
	if !o.Tasks {
		return false
	}
	for _, d := range defaultTaskDirs {
		if strings.HasPrefix(p, d+"/") || strings.Contains(p, "/"+d+"/") {
			return true
		}
	}
	return false
}

// Scan walks the repository and reads every mise file it finds. Every file that
// cannot be read or parsed (including a symlink out of the repository or
// to a device, and a file over 2 MiB) is collected first; Scan then
// returns a *ReadError listing them all. Files under opts.ExemptPaths are
// left out of that list, except a lockfile a checked config pairs with.
func Scan(fsys FS, opts Options) (*ir.MiseScan, error) {
	exempt, err := compileExempt(opts.ExemptPaths)
	if err != nil {
		return nil, err
	}
	scan := &ir.MiseScan{}
	unreadable := unreadableSet{}
	var configs []configFile
	var toolVersions []string
	var localConfigs []string

	// visited holds the real path of every directory walked, so a
	// directory symlink is followed once and a link loop stops.
	visited := map[string]bool{}
	var walk func(dir, relBase string)
	walk = func(dir, relBase string) {
		_ = fs.WalkDir(fsys, dir, func(p string, d fs.DirEntry, err error) error {
			rel := path.Join(relBase, relUnder(dir, p))
			if rel == "." {
				rel = ""
			}
			if err != nil {
				// Only a mise file that cannot be read makes the scan
				// incomplete. An unreadable directory (a root-owned
				// volume, a broken permission) is skipped like any other
				// directory.
				if p == dir {
					return nil
				}
				if _, ok := classify(rel); ok || (opts.ToolVersions && path.Base(rel) == ".tool-versions") {
					unreadable.add(rel, err)
				}
				return nil
			}
			name := d.Name()
			if d.IsDir() {
				if p != dir && skipDir(name) {
					return fs.SkipDir
				}
				if real, err := fsys.Resolve(p); err == nil {
					if p != dir && visited[real] {
						return fs.SkipDir
					}
					visited[real] = true
				}
				return nil
			}
			_, isConfig := classify(rel)
			isToolVersions := name == ".tool-versions"
			if d.Type()&fs.ModeSymlink != 0 && !isConfig && !isToolVersions {
				followDirLink(fsys, p, rel, name, visited, unreadable, walk)
				return nil
			}
			if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
				// A device or pipe named like a mise file is never read. A
				// symlink goes on to readFile, which follows it only to a
				// regular file inside the repository.
				if isConfig || (opts.ToolVersions && isToolVersions) {
					unreadable.add(rel, errors.New("not a regular file"))
				}
				return nil
			}
			if isToolVersions {
				if opts.ToolVersions {
					toolVersions = append(toolVersions, rel)
				}
				return nil
			}
			if cf, ok := classify(rel); ok {
				configs = append(configs, cf)
			} else if isLocalConfig(rel) {
				localConfigs = append(localConfigs, rel)
			}
			return nil
		})
	}
	walk(".", "")
	configs, scan.LocalConfigs = keepTrackedLocal(configs, localConfigs, opts.Tracked, exempt)

	monorepoRootLock, layoutKnown := rootLockfileForMonorepo(fsys, configs)
	locks := map[string]*lockFile{}
	declared := map[string]map[string]bool{} // project dir -> tool names
	// Project dirs holding an unreadable config: what they declare is
	// unknown, so their .tool-versions is not judged.
	unreadableDirs := map[string]bool{}
	neededLocks := map[string]bool{}
	// lockSettings records each readable config's own
	// `[settings] lockfile`, for inheritLockfileSetting.
	var lockSettings []lockSetting
	own := map[string]*projectTasks{} // project dir -> what its configs declare

	for _, cf := range configs {
		doc, err := readTOML(fsys, cf.rel)
		if err != nil {
			unreadable.add(cf.rel, err)
			unreadableDirs[cf.projDir] = true
			continue
		}
		lockDir := cf.lockDir
		if monorepoRootLock && !cf.isRootFS {
			lockDir = ""
		}
		lockName := "mise.lock"
		if cf.env != "" {
			lockName = "mise." + cf.env + ".lock"
		}
		lockRel := path.Join(lockDir, lockName)
		lock, ok := locks[lockRel]
		if !ok {
			lock = &lockFile{}
			if opts.Lockfiles {
				lock = readLock(fsys, lockRel, unreadable)
			}
			locks[lockRel] = lock
		}
		if !exempt.matches(cf.rel) {
			// A checked config needs its lockfile, exempt or not.
			neededLocks[lockRel] = true
		}

		setting, set := lockfileSetting(doc)
		lockSettings = append(lockSettings, lockSetting{cf: cf, value: setting, set: set})
		mc := ir.MiseConfig{
			Path:             cf.rel,
			Lockfile:         ir.MiseLockfile{Path: lockRel, Present: lock.present, Version: lock.version},
			LockfileDisabled: set && !setting,
			// A subproject's lockfile depends on the root config's
			// [monorepo] setting; an unreadable root leaves it unknown.
			LockfileUnknown: !layoutKnown && !cf.isRootFS,
			SourceSettings:  sourceSettings(doc),
			Local:           cf.local,
		}
		for _, t := range tools(doc) {
			if t.Unreadable == "" {
				t.Locked = lock.match(t.Name, t.Request)
			}
			mc.Tools = append(mc.Tools, t)
			if declared[cf.projDir] == nil {
				declared[cf.projDir] = map[string]bool{}
			}
			declared[cf.projDir][toolName(t.Name)] = true
		}
		scan.Configs = append(scan.Configs, mc)
		// mise loads a mise.<env>.toml only when MISE_ENV names it, so its
		// tasks are not what `mise run` sees by default.
		if cf.env == "" || cf.local {
			if own[cf.projDir] == nil {
				own[cf.projDir] = &projectTasks{}
			}
			own[cf.projDir].addConfig(cf.rel, cf.projDir, cf.local, doc)
		}
	}
	inheritLockfileSetting(scan.Configs, lockSettings)
	if opts.Tasks {
		scan.Projects = collectProjects(fsys, own, unreadableDirs, unreadable)
	}

	// .tool-versions is also asdf's file: it only says something about
	// mise when the repository uses mise at all.
	if len(configs) == 0 {
		toolVersions = nil
	}
	for _, rel := range toolVersions {
		names, err := readToolVersions(fsys, rel)
		if err != nil {
			unreadable.add(rel, err)
			continue
		}
		dir := path.Dir(rel)
		if dir == "." {
			dir = ""
		}
		if unreadableDirs[dir] {
			continue
		}
		for _, n := range names {
			if declared[dir][toolName(n)] {
				continue
			}
			scan.ToolVersions = append(scan.ToolVersions, ir.MiseToolVersionsEntry{Path: rel, Name: n})
		}
	}

	sort.Slice(scan.Configs, func(i, j int) bool { return scan.Configs[i].Path < scan.Configs[j].Path })
	if failed := unreadable.report(exempt, neededLocks); len(failed) > 0 {
		return nil, &ReadError{Files: failed}
	}
	return scan, nil
}

// asdfNames maps the asdf plugin names mise reads as one of its own tools
// (checked with mise 2026.11.16: `nodejs 22` in .tool-versions is node).
var asdfNames = map[string]string{"nodejs": "node", "golang": "go"}

// toolName is the name mise knows a tool key by: an asdf plugin name is
// read as the mise tool it stands for, so `nodejs` in .tool-versions and
// `node` in mise.toml are the same tool.
func toolName(key string) string {
	if n, ok := asdfNames[key]; ok {
		return n
	}
	return key
}

// miseDirNames are the directory names mise reads config from. A symlink
// with one of these names that leaves the repository hides config mise
// would load, so it fails the scan instead of being skipped.
var miseDirNames = map[string]bool{".config": true, ".mise": true, "mise": true, "conf.d": true}

// followDirLink walks the directory a symlink at p points to, under the
// link's own path (rel), as mise sees it. Only a target inside the
// repository is walked, and only once (visited). A link that is skipped
// by name (vendor, a hidden directory mise ignores) is not followed. A
// link named like a mise config directory that points outside the
// repository, or nowhere, is unreadable: mise would follow it.
func followDirLink(fsys FS, p, rel, name string, visited map[string]bool, unreadable unreadableSet, walk func(dir, relBase string)) {
	if skipDir(name) {
		return
	}
	target, err := fsys.Resolve(p)
	if err != nil {
		if miseDirNames[name] {
			unreadable.add(rel, err)
		}
		return
	}
	info, err := fs.Stat(fsys, target)
	if err != nil || !info.IsDir() || visited[target] {
		return
	}
	walk(target, rel)
}

// report lists the failed files in path order, leaving out those under
// exempt paths unless a checked config needs them.
func (u unreadableSet) report(exempt exemptSets, needed map[string]bool) []UnreadableFile {
	var out []UnreadableFile
	for rel, why := range u {
		if exempt.matches(rel) && !needed[rel] {
			continue
		}
		out = append(out, UnreadableFile{Path: rel, Reason: why})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// exemptSets is one compiled glob list per configuration; a path is
// exempt when every list matches it.
type exemptSets [][]*glob.Pattern

func compileExempt(lists [][]string) (exemptSets, error) {
	out := make(exemptSets, 0, len(lists))
	for _, l := range lists {
		g, err := compileGlobs(l)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, nil
}

// matches reports whether every configuration exempts rel.
func (e exemptSets) matches(rel string) bool {
	if len(e) == 0 {
		return false
	}
	for _, set := range e {
		if !matchAny(set, rel) {
			return false
		}
	}
	return true
}

// compileGlobs compiles path globs with `/` as the separator, the way
// the policies' glob.match(pattern, ["/"], path) reads them.
func compileGlobs(patterns []string) ([]*glob.Pattern, error) {
	out := make([]*glob.Pattern, 0, len(patterns))
	for _, p := range patterns {
		g, err := glob.Compile(p, '/')
		if err != nil {
			return nil, fmt.Errorf("mise.exemptPaths: invalid glob %q: %w", p, err)
		}
		out = append(out, g)
	}
	return out, nil
}

func matchAny(globs []*glob.Pattern, s string) bool {
	for _, g := range globs {
		if g.Match(s) {
			return true
		}
	}
	return false
}

// keepTrackedLocal drops the local configs git does not track: a
// personal mise.local.toml on a developer's machine is neither read nor
// reported. It returns the configs to read and the tracked local configs
// outside exempt paths, in path order, for ISSUE-1019. localOnly are the
// local configs classify does not read as configs (mise.<env>.local.toml,
// config.<env>.local.toml).
func keepTrackedLocal(configs []configFile, localOnly []string, tracked func([]string) []string, exempt exemptSets) ([]configFile, []string) {
	candidates := slices.Clone(localOnly)
	for _, cf := range configs {
		if cf.local {
			candidates = append(candidates, cf.rel)
		}
	}
	if len(candidates) == 0 {
		return configs, nil
	}
	keep := map[string]bool{}
	kept := candidates
	if tracked != nil {
		kept = tracked(candidates)
	}
	for _, p := range kept {
		keep[p] = true
	}
	out := configs[:0]
	for _, cf := range configs {
		if !cf.local || keep[cf.rel] {
			out = append(out, cf)
		}
	}
	var local []string
	for _, p := range candidates {
		if keep[p] && !exempt.matches(p) {
			local = append(local, p)
		}
	}
	sort.Strings(local)
	return out, local
}

// isLocalConfig reports whether rel is a mise local config: a config name
// with `.local` before `.toml` (mise.local.toml, mise.<env>.local.toml,
// config.local.toml in a mise directory, conf.d/*.local.toml). mise loads
// it next to the config it extends; it is personal and not meant to be
// committed (https://mise.jdx.dev/glossary.html#mise-local-toml).
func isLocalConfig(rel string) bool {
	base, found := strings.CutSuffix(rel, ".local.toml")
	if !found {
		return false
	}
	_, ok := classify(base + ".toml")
	return ok
}

// classify reports whether rel is a mise config, and where its lockfile
// and project directory are. A local file (*.local.toml) is meant to be
// personal, but mise loads it when it is committed: Scan keeps it only
// when git tracks it (Options.Tracked), lists it in LocalConfigs
// (ISSUE-1019), and the sources and versions checks judge it; the
// lockfile check does not.
func classify(rel string) (configFile, bool) {
	dir, name := path.Split(rel)
	dir = strings.TrimSuffix(dir, "/")
	parts := []string{}
	if dir != "" {
		parts = strings.Split(dir, "/")
	}

	// conf.d fragments share the lockfile of the conf.d's parent
	// directory (mise/conf.d/*.toml, mise/conf.d/*/mise.toml, ...).
	for i, seg := range parts {
		if seg != "conf.d" || i == 0 || !isMiseDir(parts[:i]) {
			continue
		}
		if !strings.HasSuffix(name, ".toml") {
			return configFile{}, false
		}
		lockDir := strings.Join(parts[:i], "/")
		proj := projectDirOf(parts[:i])
		return configFile{rel: rel, lockDir: lockDir, projDir: proj, isRootFS: proj == "", local: strings.HasSuffix(name, ".local.toml")}, true
	}

	if m := miseFileRe.FindStringSubmatch(name); m != nil {
		proj := dir
		if isMiseDir(parts) {
			proj = projectDirOf(parts)
		} else if len(parts) > 0 && parts[len(parts)-1] == ".config" {
			proj = strings.Join(parts[:len(parts)-1], "/")
		}
		return configFile{rel: rel, lockDir: dir, env: m[1], projDir: proj, isRootFS: proj == "", local: m[1] == "local"}, true
	}
	if m := configFileRe.FindStringSubmatch(name); m != nil && isMiseDir(parts) {
		proj := projectDirOf(parts)
		return configFile{rel: rel, lockDir: dir, env: m[1], projDir: proj, isRootFS: proj == "", local: m[1] == "local"}, true
	}
	return configFile{}, false
}

// isMiseDir reports whether the directory parts end in a mise config
// directory: mise, .mise or .config/mise.
func isMiseDir(parts []string) bool {
	n := len(parts)
	if n == 0 {
		return false
	}
	last := parts[n-1]
	if last == ".mise" {
		return true
	}
	if last == "mise" {
		return true
	}
	return false
}

// projectDirOf returns the project directory a mise directory belongs to
// (the directory holding mise/, .mise/ or .config/).
func projectDirOf(parts []string) string {
	n := len(parts)
	if n >= 2 && parts[n-1] == "mise" && parts[n-2] == ".config" {
		return strings.Join(parts[:n-2], "/")
	}
	return strings.Join(parts[:n-1], "/")
}

// rootLockfileForMonorepo reports whether a config of the root project
// sets `[monorepo] lockfile = true`: subproject tools then go to the
// root lockfiles. known is false when a root config cannot be read: the
// setting may hide in it, so where subproject tools are locked is unknown.
func rootLockfileForMonorepo(fsys FS, configs []configFile) (mono, known bool) {
	known = true
	for _, cf := range configs {
		if !cf.isRootFS || cf.local {
			continue
		}
		doc, err := readTOML(fsys, cf.rel)
		if err != nil {
			known = false // the config itself is reported as unreadable
			continue
		}
		m, ok := doc["monorepo"].(map[string]any)
		if !ok {
			continue
		}
		if b, ok := m["lockfile"].(bool); ok && b {
			mono = true
		}
	}
	if mono {
		known = true // a readable root config settles it
	}
	return mono, known
}

// lockfileSetting returns the config's own `[settings] lockfile` value,
// and whether it sets one.
func lockfileSetting(doc map[string]any) (value, set bool) {
	settings, ok := doc["settings"].(map[string]any)
	if !ok {
		return false, false
	}
	value, set = settings["lockfile"].(bool)
	return value, set
}

// lockSetting is one config's own `[settings] lockfile`.
type lockSetting struct {
	cf    configFile
	value bool
	set   bool
}

// inheritLockfileSetting applies `[settings] lockfile` the way mise does
// to a config that does not set it: mise merges the settings of every
// config from the project directory up to the root, the closest one
// winning. So `lockfile = false` in the root mise.toml turns lockfiles
// off for every subproject that does not set it back to true. The
// config then has LockfileDisabled and LockfileDisabledBy naming the
// config that set it. Env configs (mise.<env>.toml) only apply with their
// env, so they are not inherited from. configs and settings are in the
// same order.
func inheritLockfileSetting(configs []ir.MiseConfig, settings []lockSetting) {
	// The setting of each project directory, from its non-env configs:
	// false wins over true when two files of one directory disagree.
	type dirSetting struct {
		value bool
		by    string
	}
	byDir := map[string]dirSetting{}
	for _, ls := range settings {
		if !ls.set || ls.cf.env != "" {
			continue
		}
		cur, seen := byDir[ls.cf.projDir]
		if !seen || (cur.value && !ls.value) {
			byDir[ls.cf.projDir] = dirSetting{value: ls.value, by: ls.cf.rel}
		}
	}
	for i, ls := range settings {
		if ls.set {
			continue
		}
		for dir := ls.cf.projDir; ; dir = parentDir(dir) {
			if ds, ok := byDir[dir]; ok {
				if !ds.value {
					configs[i].LockfileDisabled = true
					configs[i].LockfileDisabledBy = ds.by
				}
				break
			}
			if dir == "" {
				break
			}
		}
	}
}

// parentDir is the parent of a slash-separated repository directory, ""
// for the root.
func parentDir(dir string) string {
	parent := path.Dir(dir)
	if parent == "." || parent == "/" {
		return ""
	}
	return parent
}

// tools reads the [tools] table. A value is a string, an array of
// strings, or a table with a version.
func tools(doc map[string]any) []ir.MiseTool {
	table, ok := doc["tools"].(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(table))
	for k := range table {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var out []ir.MiseTool
	for _, key := range keys {
		name := toolKeyOptionsRe.ReplaceAllString(key, "")
		// Each element of an array carries its own options, so a request
		// gets the options of the table it was written in.
		items, ok := table[key].([]any)
		if !ok {
			items = []any{table[key]}
		}
		for _, item := range items {
			opts := sourceOptions(key, item)
			for _, req := range requests(item) {
				t := ir.MiseTool{Name: name, Request: req.value, Unreadable: req.unreadable, SourceOptions: opts}
				out = append(out, t)
			}
		}
	}
	return out
}

// sourceOptionNames are the string tool options that change where mise
// downloads a tool from: api_url (another GitHub host), url (a URL instead
// of a release asset), and the pypi/pipx backend's registry_url,
// pipx_args and uvx_args (which can carry --index-url). asset_pattern is
// not one: it picks an asset of the same release.
var sourceOptionNames = []string{"api_url", "pipx_args", "registry_url", "url", "uvx_args"}

// argOptionNames are the source options that hold a command line rather
// than a URL. Only the URLs in them count (see argURLs).
var argOptionNames = []string{"pipx_args", "uvx_args"}

// argURLRe is a URL with a scheme pip, pipx or uv downloads from.
var argURLRe = regexp.MustCompile(`(?i)(?:git\+)?(?:https?|ssh|file|ftp)://\S+`)

// argURLs returns every URL in a pip, pipx or uv argument string, in
// order, whatever flag carries it: pip accepts a value attached to a short
// flag (`-ihttps://...`) and any unambiguous prefix of a long one
// (`--extra-index`), so flags are not parsed. Tokens are split on spaces,
// quotes and `=`, which also gives the URL of uv's `--index name=URL`. A
// token holding `://` with no known scheme is kept whole, so it is judged
// too (fail closed). An argument with no URL, such as `--include-deps`,
// gives nothing.
func argURLs(args string) []string {
	var out []string
	split := func(r rune) bool { return unicode.IsSpace(r) || r == '\'' || r == '"' || r == '=' }
	for _, tok := range strings.FieldsFunc(args, split) {
		if !strings.Contains(tok, "://") {
			continue
		}
		if u := argURLRe.FindString(tok); u != "" {
			tok = u
		}
		out = append(out, tok)
	}
	return out
}

// sourceOption returns the options a source option name and value give:
// the value itself, or for pipx_args/uvx_args one option per URL they
// hold (none when they hold none, as with `--include-deps`).
func sourceOption(name, value string) []ir.MiseToolOption {
	if !slices.Contains(argOptionNames, name) {
		return []ir.MiseToolOption{{Name: name, Value: value}}
	}
	var out []ir.MiseToolOption
	for _, u := range argURLs(value) {
		out = append(out, ir.MiseToolOption{Name: name, Value: u})
	}
	return out
}

// indexEnvVars are the environment variables that point a package
// manager mise runs (go, pip, uv, npm) at another index, or turn off Go's
// checksum database. They count in a tool's install_env (ISSUE-1016),
// along with npm's scoped registries (isIndexEnvVar).
var indexEnvVars = []string{
	"GONOSUMDB", "GOPROXY", "GOSUMDB",
	"NPM_CONFIG_REGISTRY",
	"PIP_EXTRA_INDEX_URL", "PIP_INDEX_URL",
	"UV_DEFAULT_INDEX", "UV_EXTRA_INDEX_URL", "UV_INDEX", "UV_INDEX_URL",
}

// isIndexEnvVar reports whether an install_env key is one of
// indexEnvVars, or an npm scoped registry (`NPM_CONFIG_@scope:registry`,
// any case, as npm reads it).
func isIndexEnvVar(k string) bool {
	if slices.Contains(indexEnvVars, k) {
		return true
	}
	u := strings.ToUpper(k)
	return strings.HasPrefix(u, "NPM_CONFIG_@") && strings.HasSuffix(u, ":REGISTRY")
}

// sourceOptions returns the source options of a tool, from its key
// ("tool[api_url=...]") and its value (a table, or the tables of an
// array), sorted by name then value.
func sourceOptions(key string, v any) []ir.MiseToolOption {
	var out []ir.MiseToolOption
	if m := toolKeyOptionsRe.FindString(key); m != "" {
		for kv := range strings.SplitSeq(strings.Trim(m, "[]"), ",") {
			k, val, ok := strings.Cut(kv, "=")
			if k = strings.TrimSpace(k); ok && slices.Contains(sourceOptionNames, k) {
				out = append(out, sourceOption(k, strings.TrimSpace(val))...)
			}
		}
	}
	out = append(out, tableSourceOptions(v)...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

// tableSourceOptions reads api_url, url and platforms.<os-arch>.url from
// a tool table. The platform tables come nested
// (`platforms = { linux-x64 = { url = ... } }`, or the dotted key
// `platforms.linux-x64.url`) or as a quoted key ("platforms.linux-x64").
func tableSourceOptions(v any) []ir.MiseToolOption {
	var out []ir.MiseToolOption
	switch val := v.(type) {
	case []any:
		for _, e := range val {
			out = append(out, tableSourceOptions(e)...)
		}
	case map[string]any:
		for _, name := range sourceOptionNames {
			if s, ok := val[name].(string); ok {
				out = append(out, sourceOption(name, s)...)
			}
		}
		// indexes = [{ name = "x", url = "..." }]: one option per index.
		if idx, ok := val["indexes"].([]any); ok {
			for _, e := range idx {
				if m, ok := e.(map[string]any); ok {
					if s, ok := m["url"].(string); ok {
						out = append(out, ir.MiseToolOption{Name: "indexes", Value: s})
					}
				}
			}
		}
		if env, ok := val["install_env"].(map[string]any); ok {
			for k, v := range env {
				if s, ok := v.(string); ok && isIndexEnvVar(k) {
					out = append(out, ir.MiseToolOption{Name: "install_env." + k, Value: s})
				}
			}
		}
		for k, pv := range val {
			pm, ok := pv.(map[string]any)
			if !ok {
				continue
			}
			if k == "platforms" {
				for p, ppv := range pm {
					out = append(out, platformURL(p, ppv)...)
				}
			}
			if p, found := strings.CutPrefix(k, "platforms."); found {
				out = append(out, platformURL(p, pm)...)
			}
		}
	}
	return out
}

// platformURL returns the url option of one platform table.
func platformURL(platform string, v any) []ir.MiseToolOption {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	s, ok := m["url"].(string)
	if !ok {
		return nil
	}
	return []ir.MiseToolOption{{Name: "platforms." + platform + ".url", Value: s}}
}

// sourceSettings returns one entry per target of the config's
// `[settings] url_replacements` (ISSUE-1015), sorted by value. mise sends
// a download to the replacement first, and the lockfile keeps the original
// URL, so only the config shows it. Other settings that point mise at a
// mirror or a registry (go.download_mirror, node.mirror_url,
// pypi.registry_url, ...) are not read (#678). The download URL locked in
// mise.lock is checked instead (ISSUE-1014), but only binary backends
// (aqua, github, gitlab, ubi, http) lock one: a mirror for go, npm, cargo
// or pip tools is not checked.
func sourceSettings(doc map[string]any) []ir.MiseSetting {
	var out []ir.MiseSetting
	if settings, ok := doc["settings"].(map[string]any); ok {
		for _, v := range settingValues(settings, "url_replacements") {
			for _, s := range settingStrings(v) {
				out = append(out, ir.MiseSetting{Name: "url_replacements", Value: s})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// settingValues returns every value a dotted setting has: nested
// (`aqua.registries = ...` under [settings] decodes as
// settings.aqua.registries) and as a quoted key ("aqua.registries"). Both
// can be written in one file, so both are kept.
func settingValues(settings map[string]any, name string) []any {
	var out []any
	if v, ok := settings[name]; ok {
		out = append(out, v)
	}
	var cur any = settings
	for part := range strings.SplitSeq(name, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return out
		}
		if cur, ok = m[part]; !ok {
			return out
		}
	}
	if !strings.Contains(name, ".") {
		return out // the nested walk found the same top-level key
	}
	return append(out, cur)
}

// settingStrings returns the URLs of a setting value: a string, an array
// of strings, or a table (url_replacements) whose values are the targets.
func settingStrings(v any) []string {
	switch val := v.(type) {
	case string:
		return []string{val}
	case []any:
		var out []string
		for _, e := range val {
			out = append(out, settingStrings(e)...)
		}
		return out
	case map[string]any:
		var out []string
		for _, e := range val {
			out = append(out, settingStrings(e)...)
		}
		return out
	}
	return nil
}

type request struct {
	value      string
	unreadable string
}

func requests(v any) []request {
	switch val := v.(type) {
	case string:
		return []request{readRequest(val)}
	case []any:
		var out []request
		for _, e := range val {
			out = append(out, requests(e)...)
		}
		return out
	case map[string]any:
		if ver, ok := val["version"]; ok {
			return requests(ver)
		}
		return []request{{unreadable: "the tool has no version"}}
	default:
		// An unquoted version (node = 24, python = 3.12) is a TOML number,
		// which mise rejects ("expected tool list"): no mise lock can match it.
		return []request{{value: fmt.Sprint(val), unreadable: "the version is not a quoted string, which mise rejects"}}
	}
}

func readRequest(s string) request {
	if strings.Contains(s, "{{") {
		return request{value: s, unreadable: "the version is a template, which Plumber cannot resolve without running mise"}
	}
	if strings.TrimSpace(s) == "" {
		return request{value: s, unreadable: "the version is empty"}
	}
	return request{value: s}
}

// lockFile is a parsed mise.lock.
type lockFile struct {
	present bool
	version int
	entries map[string][]lockEntry
}

type lockEntry struct {
	specifiers []string
	entry      ir.MiseLockEntry
}

// match returns the entry of tool name whose specifiers contain req.
// mise writes one entry per platform when a tool's options differ by
// platform (a `platforms.<os-arch>.url`), each with the same specifiers,
// so the platforms of every matching entry are merged into the first.
// Format 0 has no specifiers, so nothing matches.
func (l *lockFile) match(name, req string) *ir.MiseLockEntry {
	if l == nil || !l.present {
		return nil
	}
	var out *ir.MiseLockEntry
	for _, e := range l.entries[name] {
		if !slices.Contains(e.specifiers, req) {
			continue
		}
		if out == nil {
			entry := e.entry
			entry.Platforms = slices.Clone(e.entry.Platforms)
			out = &entry
			continue
		}
		out.Platforms = append(out.Platforms, e.entry.Platforms...)
	}
	if out != nil {
		sort.SliceStable(out.Platforms, func(i, j int) bool { return out.Platforms[i].Platform < out.Platforms[j].Platform })
	}
	return out
}

func readLock(fsys FS, rel string, unreadable unreadableSet) *lockFile {
	doc, err := readTOML(fsys, rel)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			unreadable.add(rel, err)
		}
		return &lockFile{}
	}
	lf := &lockFile{present: true, entries: map[string][]lockEntry{}}
	if v, ok := doc["lockfile_version"].(int64); ok {
		lf.version = int(v)
	}
	toolsTable, _ := doc["tools"].(map[string]any)
	for name, raw := range toolsTable {
		var items []map[string]any
		switch val := raw.(type) {
		case []any: // [[tools.<name>]]
			for _, it := range val {
				if m, ok := it.(map[string]any); ok {
					items = append(items, m)
				}
			}
		case map[string]any: // [tools.<name>], older files
			items = append(items, val)
		}
		for _, it := range items {
			lf.entries[name] = append(lf.entries[name], parseLockEntry(it))
		}
	}
	return lf
}

func parseLockEntry(m map[string]any) lockEntry {
	e := lockEntry{}
	e.entry.Version, _ = m["version"].(string)
	e.entry.Backend, _ = m["backend"].(string)
	if specs, ok := m["specifiers"].([]any); ok {
		for _, s := range specs {
			if str, ok := s.(string); ok {
				e.specifiers = append(e.specifiers, str)
			}
		}
	}
	platforms := map[string]map[string]any{}
	for k, v := range m {
		pm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		if p, found := strings.CutPrefix(k, "platforms."); found {
			platforms[p] = pm
		}
		if k == "platforms" {
			for p, pv := range pm {
				if ppm, ok := pv.(map[string]any); ok {
					platforms[p] = ppm
				}
			}
		}
	}
	names := make([]string, 0, len(platforms))
	for p := range platforms {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		pm := platforms[p]
		lp := ir.MiseLockPlatform{Platform: p}
		lp.URL, _ = pm["url"].(string)
		if lp.URL == "" {
			lp.URL, _ = pm["url_api"].(string)
		}
		lp.Checksum, _ = pm["checksum"].(string)
		lp.Provenance = provenanceName(pm["provenance"])
		e.entry.Platforms = append(e.entry.Platforms, lp)
	}
	return e
}

// provenanceName reads a platform's provenance: a string ("slsa") or a
// table keyed by the kind ({ slsa = { url = "..." } }).
func provenanceName(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return strings.Join(keys, ",")
	}
	return ""
}

// readToolVersions returns the tool names of a .tool-versions file.
func readToolVersions(fsys FS, name string) ([]string, error) {
	data, err := readFile(fsys, name)
	if err != nil {
		return nil, err
	}
	var names []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		names = append(names, fields[0])
	}
	return names, sc.Err()
}

func readTOML(fsys FS, name string) (map[string]any, error) {
	data, err := readFile(fsys, name)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// readFile reads the mise file name of the repository. A symlink
// is followed, as mise follows it, but only to a regular file inside the
// repository: a link out of it would read host files, and a link to a
// device such as /dev/zero (Stat size 0) would never end. The read itself
// is capped, whatever Stat reports. A refused file, including a broken
// link, is unreadable, which stops the run; only a path with nothing at
// it reports not-exist.
func readFile(fsys FS, name string) ([]byte, error) {
	target, err := fsys.Resolve(name)
	if err != nil {
		return nil, err
	}
	info, err := fs.Stat(fsys, target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	f, err := fsys.Open(target)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }() // read-only: a close error changes nothing
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	return data, nil
}

// resolveInRepo returns where p (an absolute path under root) really is,
// relative to the repository root and slash separated, with every symlink
// of the path resolved (the file itself or any directory above it), when
// that is inside root. A path with nothing at it keeps its not-exist error; a
// broken link or a path that resolves out of root is an error that is not
// not-exist, so the file counts as unreadable.
func resolveInRepo(root, p string) (string, error) {
	if _, err := os.Lstat(p); err != nil {
		return "", err
	}
	target, err := filepath.EvalSymlinks(p)
	if err != nil {
		// %v, not %w: a broken link exists in the repository, so its
		// not-exist must not read as a missing file.
		return "", fmt.Errorf("broken symlink: %s", reason(err))
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("resolves outside the repository")
	}
	return filepath.ToSlash(rel), nil
}

// relUnder returns the FS name p relative to the FS directory dir, which
// holds it.
func relUnder(dir, p string) string {
	switch {
	case p == dir:
		return "."
	case dir == ".":
		return p
	}
	return strings.TrimPrefix(p, dir+"/")
}
