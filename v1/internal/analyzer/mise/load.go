package mise

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

const maxBytes = 2 << 20

func Load(fsys fs.FS, tracked func(paths []string) []string) *document.Document {
	configs, unread := walk(fsys)
	d := &document.Document{Configs: []*model.Config{}, Unread: unread}
	for _, p := range withoutPersonal(configs, tracked) {
		c, err := readConfig(fsys, p)
		if err != nil {
			d.Unread = append(d.Unread, document.UnreadFile{Path: p, Err: err})
			c = &model.Config{Path: p}
		}
		d.Configs = append(d.Configs, c)
	}
	return d
}

func withoutPersonal(configs []string, tracked func(paths []string) []string) []string {
	var local []string
	for _, p := range configs {
		if model.IsLocal(p) {
			local = append(local, p)
		}
	}
	committed := tracked(local)
	return slices.DeleteFunc(configs, func(p string) bool { return model.IsLocal(p) && !slices.Contains(committed, p) })
}

func readConfig(fsys fs.FS, p string) (*model.Config, error) {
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
	data, err := fs.ReadFile(fsys, p)
	if err != nil {
		return nil, err
	}
	return model.ParseConfig(p, data)
}
