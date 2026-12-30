package mise

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/need"
	"github.com/getplumber/plumber/v1/internal/check"
)

const maxBytes = 2 << 20

func Load(ctx context.Context, in analyzer.Input, controls []check.Control) (*document.Document, error) {
	fsys := in.Files
	tracked := func(paths []string) []string { return in.Tracked(ctx, paths) }
	files, links, unread := walk(fsys)
	if len(links) > 0 {
		if _, err := in.FetchFiles(ctx, links); err != nil {
			return nil, err
		}
		files, _, unread = walk(fsys)
	}
	d := &document.Document{Running: checkNames(controls), Unread: unread}
	for _, f := range unread {
		d.UnreadFolders = append(d.UnreadFolders, f.Path)
	}
	local := slices.DeleteFunc(slices.Clone(files), func(p string) bool { return !model.IsLocal(p) })
	d.LocalConfigs = tracked(local)
	files = slices.DeleteFunc(files, func(p string) bool { return model.IsLocal(p) && !slices.Contains(d.LocalConfigs, p) })
	for _, p := range files {
		if location, ok := model.Locate(p); ok {
			d.Configs = append(d.Configs, loadConfig(fsys, d, p, location))
		}
	}
	d.PairLockfiles()
	if check.AnyReads(controls, need.Lockfiles) {
		loadLockfiles(fsys, d, tracked, check.AnyReads(controls, need.LocalLockfiles))
	}
	if check.AnyReads(controls, need.ToolVersions) && len(d.Configs) > 0 {
		loadToolVersions(fsys, d, files)
	}
	if check.AnyReads(controls, need.Tasks) {
		if err := loadTasks(ctx, in, d, maxTaskFiles); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func checkNames(controls []check.Control) []string {
	var names []string
	for _, c := range controls {
		for _, ck := range c.Checks {
			names = append(names, c.Name+"."+ck.Name)
		}
	}
	return names
}

func loadConfig(fsys fs.FS, d *document.Document, p string, location model.Location) *document.Config {
	c, err := parse(fsys, p, model.ParseConfig)
	if err != nil {
		d.Unread = append(d.Unread, document.UnreadFile{Path: p, Err: err})
		return &document.Config{Config: &model.Config{Plumber: model.ConfigFacts{Path: p}}, Location: location, Unread: true}
	}
	return &document.Config{Config: c, Location: location}
}

func loadLockfiles(fsys fs.FS, d *document.Document, tracked func(paths []string) []string, local bool) {
	users := map[string][]string{}
	for _, c := range d.Configs {
		p := c.Lockfile.Path
		if _, err := fs.Lstat(fsys, p); (local || !model.IsLocal(c.Plumber.Path)) && !errors.Is(err, fs.ErrNotExist) {
			users[p] = append(users[p], c.Plumber.Path)
		}
	}
	d.Lockfiles = map[string]*model.Lockfile{}
	for _, p := range tracked(slices.Sorted(maps.Keys(users))) {
		l, err := parse(fsys, p, model.ParseLockfile)
		if err != nil {
			d.Unread = append(d.Unread, document.UnreadFile{Path: p, Err: err, UsedBy: users[p]})
			for _, c := range d.Configs {
				c.Lockfile.Known = c.Lockfile.Known && c.Lockfile.Path != p
			}
			continue
		}
		d.Lockfiles[p] = l
	}
}

func loadToolVersions(fsys fs.FS, d *document.Document, files []string) {
	for _, p := range files {
		if path.Base(p) != model.ToolVersionsName {
			continue
		}
		v, err := parse(fsys, p, model.ParseToolVersions)
		if err != nil {
			d.Unread = append(d.Unread, document.UnreadFile{Path: p, Err: err})
			continue
		}
		d.ToolVersions = append(d.ToolVersions, v)
	}
}

func parse[T any](fsys fs.FS, p string, read func(name string, data []byte) (*T, error)) (*T, error) {
	data, err := readFile(fsys, p)
	if err != nil {
		return nil, err
	}
	return read(p, data)
}

func readFile(fsys fs.FS, p string) ([]byte, error) {
	info, err := fs.Stat(fsys, p)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("larger than %d MiB", maxBytes>>20)
	}
	return fs.ReadFile(fsys, p)
}
