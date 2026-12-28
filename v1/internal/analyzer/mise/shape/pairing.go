package shape

import (
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/document"
	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type Pairing struct {
	Path     string         `json:"path"`
	Local    bool           `json:"local"`
	Lockfile PairedLockfile `json:"lockfile"`
	Settings []SetBy        `json:"settings"`
}

type PairedLockfile struct {
	Path  string `json:"path"`
	Known bool   `json:"known"`
}

type SetBy struct {
	Path     string `json:"path"`
	Lockfile bool   `json:"lockfile"`
	Line     int    `json:"line"`
}

func Pair(c *document.Config) Pairing {
	out := Pairing{
		Path: c.Plumber.Path, Local: model.IsLocal(c.Plumber.Path),
		Lockfile: PairedLockfile{Path: c.Lockfile.Path, Known: c.Lockfile.Known}, Settings: []SetBy{},
	}
	for _, by := range c.Lockfile.SetBy {
		out.Settings = append(out.Settings, SetBy{Path: by.Plumber.Path, Lockfile: *by.Settings.Lockfile, Line: by.Settings.Plumber.LockfileLine})
	}
	return out
}
