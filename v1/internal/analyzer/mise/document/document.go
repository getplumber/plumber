// Package document holds what the checks of the mise analyzer read.
package document

import (
	"iter"
	"path"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
)

type Document struct {
	Running       []string
	Configs       []*Config
	LocalConfigs  []string
	Lockfiles     map[string]*model.Lockfile
	ToolVersions  []*model.ToolVersions
	UnreadFolders []string
	Unread        []UnreadFile
	Projects      []*Project
	Tasks         map[string][]Task
}

type Config struct {
	*model.Config

	Location model.Location
	Unread   bool
	Lockfile Lockfile
	Locked   bool
}

type Lockfile struct {
	Path  string
	Known bool
	SetBy []*Config
}

type UnreadFile struct {
	Path   string
	Err    error
	UsedBy []string
}

func (d *Document) ReadConfigs() iter.Seq[*Config] {
	return func(yield func(*Config) bool) {
		for _, c := range d.Configs {
			if !c.Unread && !yield(c) {
				return
			}
		}
	}
}

func (*Document) Problems() []string {
	return nil
}

type project struct {
	unread   bool
	settings []*Config
}

func (d *Document) PairLockfiles() {
	projects := map[string]*project{}
	at := func(name string) *project {
		if projects[name] == nil {
			projects[name] = &project{}
		}
		return projects[name]
	}
	for _, folder := range d.UnreadFolders {
		at(model.FolderProject(folder)).unread = true
	}
	var monorepo *Config
	for _, c := range d.Configs {
		if c.Location.Environment != "" || model.IsLocal(c.Plumber.Path) {
			continue
		}
		p := at(c.Location.Project)
		p.unread = p.unread || c.Unread
		if c.Settings.Lockfile != nil {
			p.settings = append(p.settings, c)
		}
		if c.Location.Project == "" && c.Monorepo.Lockfile {
			monorepo = c
		}
	}
	for _, c := range d.Configs {
		folder, known := c.Location.Folder, c.Location.Project == "" || !at("").unread
		if monorepo != nil {
			folder, known = sharedFolder(monorepo), true
		}
		setBy, settled := setting(c, projects)
		c.Lockfile = Lockfile{Path: path.Join(folder, c.Location.LockfileName()), Known: known && settled, SetBy: setBy}
		c.Locked = d.LockedMode(c.Location.Project)
	}
}

func (d *Document) LockedMode(folder string) bool {
	set := map[string]bool{}
	for c := range d.ReadConfigs() {
		if c.Location.Environment != "" {
			continue
		}
		if c.ToolConfig.Locked && c.Location.Project == folder {
			return true
		}
		if on := c.Settings.Locked; on != nil {
			set[c.Location.Project] = set[c.Location.Project] || *on
		}
	}
	for _, name := range model.Parents(folder) {
		if on, ok := set[name]; ok {
			return on
		}
	}
	return false
}

func sharedFolder(root *Config) string {
	if root.Location.Folder == ".config" {
		return ".config"
	}
	return ""
}

func setting(c *Config, projects map[string]*project) (setBy []*Config, settled bool) {
	if c.Settings.Lockfile != nil {
		return []*Config{c}, true
	}
	for _, name := range model.Parents(c.Location.Project) {
		p := projects[name]
		if p != nil && (p.unread || p.settings != nil) {
			return p.settings, !p.unread
		}
	}
	return nil, true
}
