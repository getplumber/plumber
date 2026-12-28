package document

import (
	"cmp"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/getplumber/plumber/v1/internal/analyzer/mise/model"
	"github.com/getplumber/plumber/v1/internal/workspace/pathglob"
)

type Project struct {
	Folder         string
	Unread         bool
	Configs        []*Config
	Includes       []Include
	IncludesFrom   string
	Excludes       []string
	ExcludesFrom   string
	ExcludesUnread bool
	DisablePaths   []string
}

type Include struct {
	Name   string
	Glob   string
	Unread bool
}

type Task struct {
	model.Task

	Path   string
	Target string
}

func (p *Project) Config() *Config {
	for _, c := range p.Configs {
		if !model.IsLocal(c.Plumber.Path) {
			return c
		}
	}
	if len(p.Configs) == 0 {
		return nil
	}
	return p.Configs[0]
}

func (d *Document) GroupProjects() {
	projects := map[string]*Project{}
	at := func(folder string) *Project {
		if projects[folder] == nil {
			projects[folder] = &Project{Folder: folder}
			d.Projects = append(d.Projects, projects[folder])
		}
		return projects[folder]
	}
	for _, folder := range d.UnreadFolders {
		at(model.FolderProject(folder)).Unread = true
	}
	for _, c := range d.Configs {
		if c.Location.Environment != "" && !model.IsLocal(c.Plumber.Path) {
			continue
		}
		for _, folder := range model.Parents(c.Location.Project) {
			at(folder)
		}
		p := at(c.Location.Project)
		p.Unread = p.Unread || c.Unread
		p.Configs = append(p.Configs, c)
	}
	slices.SortFunc(d.Projects, func(a, b *Project) int { return cmp.Compare(a.Folder, b.Folder) })
	passed := map[string]*cascade{}
	for _, p := range d.Projects {
		slices.SortFunc(p.Configs, func(a, b *Config) int {
			return cmp.Or(cmp.Compare(b.Location.Precedence(b.Plumber.Path), a.Location.Precedence(a.Plumber.Path)), cmp.Compare(b.Plumber.Path, a.Plumber.Path))
		})
		passed[p.Folder] = p.resolve(passed[model.Parent(p.Folder)])
	}
}

type cascade struct {
	includes *string
	excludes *string
}

func (p *Project) resolve(from *cascade) *cascade {
	config := p.taskConfig()
	switch {
	case config.Cascade != nil && !*config.Cascade:
		from = nil
	case config.Cascade != nil && from == nil:
		from = &cascade{}
	}
	p.disablePaths()
	p.IncludesFrom, p.ExcludesFrom = p.Folder, p.Folder
	switch {
	case config.Includes != nil:
		p.include(config.Includes)
	case from != nil && from.includes != nil:
		p.IncludesFrom = *from.includes
	default:
		p.include(model.DefaultTaskFolders)
	}
	p.exclude(config.Excludes)
	if config.Excludes == nil && from != nil && from.excludes != nil {
		p.ExcludesFrom = *from.excludes
	}
	if from == nil {
		return nil
	}
	to := *from
	if config.Includes != nil {
		to.includes = &p.Folder
	}
	if config.Excludes != nil {
		to.excludes = &p.Folder
	}
	return &to
}

func (p *Project) include(entries []string) {
	for _, entry := range entries {
		g, ok := p.glob(entry)
		p.Includes = append(p.Includes, Include{Name: entry, Glob: g, Unread: !ok})
	}
}

func (p *Project) exclude(entries []string) {
	for _, entry := range entries {
		g, ok := p.glob(entry)
		if !ok {
			p.ExcludesUnread = true
			continue
		}
		p.Excludes = append(p.Excludes, g)
	}
}

func (p *Project) disablePaths() {
	for _, c := range p.Configs {
		for _, folder := range c.Settings.Task.DisablePaths {
			if !path.IsAbs(folder) && !strings.HasPrefix(folder, "~") {
				p.DisablePaths = append(p.DisablePaths, pathglob.Join(path.Join(p.Folder, folder), ""))
			}
		}
	}
}

func (p *Project) taskConfig() model.TaskConfig {
	var out model.TaskConfig
	for _, c := range p.Configs {
		if out.Includes == nil {
			out.Includes = c.TaskConfig.Includes
		}
		if out.Excludes == nil {
			out.Excludes = c.TaskConfig.Excludes
		}
		if out.Cascade == nil {
			out.Cascade = c.TaskConfig.Cascade
		}
	}
	return out
}

var configRoot = regexp.MustCompile(`\{\{\s*config_root\s*\}\}`)

var literalInMise = strings.NewReplacer(`\`, `\\`, "{", `\{`, "}", `\}`)

func (p *Project) glob(entry string) (string, bool) {
	entry = configRoot.ReplaceAllString(entry, ".")
	if strings.Contains(entry, "{{") || strings.Contains(entry, "{%") || strings.Contains(entry, "::") || strings.HasPrefix(entry, "~") || path.IsAbs(entry) {
		return "", false
	}
	entry = pathglob.Join(p.Folder, literalInMise.Replace(entry))
	if entry == ".." || strings.HasPrefix(entry, "../") {
		return "", false
	}
	_, err := pathglob.Compile(entry)
	return entry, err == nil
}
