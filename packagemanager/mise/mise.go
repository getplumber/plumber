// Package mise reads the mise files of a local checkout (mise configs,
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

// Scan walks root and reads every mise file it finds. Every file that
// cannot be read or parsed (including a symlink out of the repository or
// to a device, and a file over 2 MiB) is collected first; Scan then
// returns a *ReadError listing them all. Files under opts.ExemptPaths are
// left out of that list, except a lockfile a checked config pairs with.
func Scan(root string, opts Options) (*ir.MiseScan, error) {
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
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			rel := path.Join(relBase, relPath(dir, p))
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
				if p != dir && (skippedDirs[name] || (strings.HasPrefix(name, ".") && !keptHiddenDirs[name])) {
					return filepath.SkipDir
				}
				if real, err := filepath.EvalSymlinks(p); err == nil {
					if p != dir && visited[real] {
						return filepath.SkipDir
					}
					visited[real] = true
				}
				return nil
			}
			_, isConfig := classify(rel)
			isToolVersions := name == ".tool-versions"
			if d.Type()&fs.ModeSymlink != 0 && !isConfig && !isToolVersions {
				followDirLink(root, p, rel, name, visited, unreadable, walk)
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
			} else if isLocalConfig(rel) && !exempt.matches(rel) {
				localConfigs = append(localConfigs, rel)
			}
			return nil
		})
	}
	walk(root, "")
	sort.Strings(localConfigs)
	scan.LocalConfigs = localConfigs

	monorepoRootLock, layoutKnown := rootLockfileForMonorepo(root, configs)
	locks := map[string]*lockFile{}
	declared := map[string]map[string]bool{} // project dir -> tool names
	// Project dirs holding an unreadable config: what they declare is
	// unknown, so their .tool-versions is not judged.
	unreadableDirs := map[string]bool{}
	neededLocks := map[string]bool{}
	// lockSettings records each readable config's own
	// `[settings] lockfile`, for inheritLockfileSetting.
	var lockSettings []lockSetting

	for _, cf := range configs {
		doc, err := readTOML(root, filepath.Join(root, filepath.FromSlash(cf.rel)))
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
				lock = readLock(root, lockRel, unreadable)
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
	}
	inheritLockfileSetting(scan.Configs, lockSettings)

	// .tool-versions is also asdf's file: it only says something about
	// mise when the repository uses mise at all.
	if len(configs) == 0 {
		toolVersions = nil
	}
	for _, rel := range toolVersions {
		names, err := readToolVersions(root, filepath.Join(root, filepath.FromSlash(rel)))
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
func followDirLink(root, p, rel, name string, visited map[string]bool, unreadable unreadableSet, walk func(dir, relBase string)) {
	if skippedDirs[name] || (strings.HasPrefix(name, ".") && !keptHiddenDirs[name]) {
		return
	}
	target, err := resolveInRepo(root, p)
	if err != nil {
		if miseDirNames[name] {
			unreadable.add(rel, err)
		}
		return
	}
	info, err := os.Stat(target)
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

// classify reports whether rel is a committed mise config, and where its
// lockfile and project directory are. Local files (*.local.toml) are
// personal and skipped here; isLocalConfig finds them.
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
		if !strings.HasSuffix(name, ".toml") || strings.HasSuffix(name, ".local.toml") {
			return configFile{}, false
		}
		lockDir := strings.Join(parts[:i], "/")
		proj := projectDirOf(parts[:i])
		return configFile{rel: rel, lockDir: lockDir, projDir: proj, isRootFS: proj == ""}, true
	}

	if m := miseFileRe.FindStringSubmatch(name); m != nil {
		if m[1] == "local" {
			return configFile{}, false
		}
		proj := dir
		if isMiseDir(parts) {
			proj = projectDirOf(parts)
		} else if len(parts) > 0 && parts[len(parts)-1] == ".config" {
			proj = strings.Join(parts[:len(parts)-1], "/")
		}
		return configFile{rel: rel, lockDir: dir, env: m[1], projDir: proj, isRootFS: proj == ""}, true
	}
	if m := configFileRe.FindStringSubmatch(name); m != nil && isMiseDir(parts) {
		if m[1] == "local" {
			return configFile{}, false
		}
		proj := projectDirOf(parts)
		return configFile{rel: rel, lockDir: dir, env: m[1], projDir: proj, isRootFS: proj == ""}, true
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
func rootLockfileForMonorepo(root string, configs []configFile) (mono, known bool) {
	known = true
	for _, cf := range configs {
		if !cf.isRootFS {
			continue
		}
		doc, err := readTOML(root, filepath.Join(root, filepath.FromSlash(cf.rel)))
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
		for _, req := range requests(table[key]) {
			t := ir.MiseTool{Name: name, Request: req.value, Unreadable: req.unreadable}
			out = append(out, t)
		}
	}
	return out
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
// Format 0 has no specifiers, so nothing matches.
func (l *lockFile) match(name, req string) *ir.MiseLockEntry {
	if l == nil || !l.present {
		return nil
	}
	for _, e := range l.entries[name] {
		if slices.Contains(e.specifiers, req) {
			entry := e.entry
			return &entry
		}
	}
	return nil
}

func readLock(root, rel string, unreadable unreadableSet) *lockFile {
	doc, err := readTOML(root, filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		if !os.IsNotExist(err) {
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
func readToolVersions(root, p string) ([]string, error) {
	data, err := readFile(root, p)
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

func readTOML(root, p string) (map[string]any, error) {
	data, err := readFile(root, p)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// readFile reads a mise file of the checkout at p, under root. A symlink
// is followed, as mise follows it, but only to a regular file inside the
// repository: a link out of it would read host files, and a link to a
// device such as /dev/zero (Stat size 0) would never end. The read itself
// is capped, whatever Stat reports. A refused file, including a broken
// link, is unreadable, which stops the run; only a path with nothing at
// it reports not-exist.
func readFile(root, p string) ([]byte, error) {
	target, err := resolveInRepo(root, p)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxFileBytes)
	}
	f, err := os.Open(target)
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

// resolveInRepo returns the file p names: p itself, or the target of a
// symlink when it resolves inside root. A path with nothing at it keeps
// its not-exist error; a broken link or a link out of root is an error
// that is not not-exist, so the file counts as unreadable.
func resolveInRepo(root, p string) (string, error) {
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return p, nil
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
		return "", errors.New("symlink points outside the repository")
	}
	return target, nil
}

func relPath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}
