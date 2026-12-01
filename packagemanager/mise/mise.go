// Package mise reads the mise files of a local checkout (mise configs,
// mise.lock files and .tool-versions) into the ir.MiseScan the
// packageManagersMustBeCompliant policies read. It parses files only and
// never runs mise: a config can run code through templates, hooks and
// plugins, and Plumber holds the policy outside the repository.
package mise

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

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

// Scan walks root and reads every mise file it finds. It never fails: a
// file that cannot be read or parsed is listed in UnreadableFiles.
func Scan(root string) *ir.MiseScan {
	scan := &ir.MiseScan{}
	var configs []configFile
	var toolVersions []string

	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			// Only a mise file that cannot be read makes the scan
			// incomplete. An unreadable directory (a root-owned volume, a
			// broken permission) is skipped like any other directory.
			if p == root {
				return nil
			}
			rel := relPath(root, p)
			if _, ok := classify(rel); ok || path.Base(rel) == ".tool-versions" {
				scan.UnreadableFiles = append(scan.UnreadableFiles, rel)
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if p == root {
				return nil
			}
			if skippedDirs[name] || (strings.HasPrefix(name, ".") && !keptHiddenDirs[name]) {
				return filepath.SkipDir
			}
			return nil
		}
		rel := relPath(root, p)
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			// A device or pipe named like a mise file is never read: it
			// fails closed. A symlink goes on to readFile, which follows
			// it only to a regular file inside the repository.
			if _, ok := classify(rel); ok || name == ".tool-versions" {
				scan.UnreadableFiles = append(scan.UnreadableFiles, rel)
			}
			return nil
		}
		if name == ".tool-versions" {
			toolVersions = append(toolVersions, rel)
			return nil
		}
		if cf, ok := classify(rel); ok {
			configs = append(configs, cf)
		}
		return nil
	})

	monorepoRootLock, layoutKnown := rootLockfileForMonorepo(root, configs)
	locks := map[string]*lockFile{}
	declared := map[string]map[string]bool{} // project dir -> tool names
	// Project dirs holding an unreadable config: what they declare is
	// unknown, so their .tool-versions is not judged.
	unreadableDirs := map[string]bool{}

	for _, cf := range configs {
		doc, err := readTOML(root, filepath.Join(root, filepath.FromSlash(cf.rel)))
		if err != nil {
			scan.UnreadableFiles = append(scan.UnreadableFiles, cf.rel)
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
			lock = readLock(root, lockRel, scan)
			locks[lockRel] = lock
		}

		mc := ir.MiseConfig{
			Path:             cf.rel,
			Lockfile:         ir.MiseLockfile{Path: lockRel, Present: lock.present, Version: lock.version},
			LockfileDisabled: lockfileDisabled(doc),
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
			declared[cf.projDir][t.Name] = true
		}
		scan.Configs = append(scan.Configs, mc)
	}

	// .tool-versions is also asdf's file: it only says something about
	// mise when the repository uses mise at all.
	if len(configs) == 0 {
		toolVersions = nil
	}
	for _, rel := range toolVersions {
		names, err := readToolVersions(root, filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			scan.UnreadableFiles = append(scan.UnreadableFiles, rel)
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
			if declared[dir][n] {
				continue
			}
			scan.ToolVersions = append(scan.ToolVersions, ir.MiseToolVersionsEntry{Path: rel, Name: n})
		}
	}

	sort.Slice(scan.Configs, func(i, j int) bool { return scan.Configs[i].Path < scan.Configs[j].Path })
	sort.Strings(scan.UnreadableFiles)
	return scan
}

// classify reports whether rel is a committed mise config, and where its
// lockfile and project directory are. Local files (*.local.toml) are
// personal and skipped.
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

// lockfileDisabled reports whether the config sets
// `[settings] lockfile = false`.
func lockfileDisabled(doc map[string]any) bool {
	settings, ok := doc["settings"].(map[string]any)
	if !ok {
		return false
	}
	b, ok := settings["lockfile"].(bool)
	return ok && !b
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

func readLock(root, rel string, scan *ir.MiseScan) *lockFile {
	doc, err := readTOML(root, filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		if !os.IsNotExist(err) {
			scan.UnreadableFiles = append(scan.UnreadableFiles, rel)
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
// link, is unreadable, which fails closed (ISSUE-1009); only a path with
// nothing at it reports not-exist.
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
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	if info.Size() > maxFileBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", p, maxFileBytes)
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
		return nil, fmt.Errorf("%s exceeds %d bytes", p, maxFileBytes)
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
		return "", fmt.Errorf("%s is a broken symlink: %v", p, err)
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(realRoot, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%s links outside the repository", p)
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
